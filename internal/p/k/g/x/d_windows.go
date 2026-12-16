package x

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
	"unicode/utf16"
	"unsafe"
)

var ecap = errors.New("capture failed")

type ds struct {
	jobs        chan func()
	quit        chan struct{}
	name        string
	closeOnce   sync.Once
	captureMu   sync.Mutex
	frame       []byte
	shiftDown   bool
	syncedShift map[uint16]bool
	buttons     uint8
}

func zn() *ds {
	name := fmt.Sprintf("RuntimeHost_%d", os.Getpid())
	d := &ds{
		jobs:        make(chan func()),
		quit:        make(chan struct{}),
		name:        name,
		syncedShift: make(map[uint16]bool),
	}
	ready := make(chan bool, 1)
	go func() {
		runtime.LockOSThread()
		h, _, _ := createDesktopW.Call(uintptr(unsafe.Pointer(wide(name))), 0, 0, 0, genericAll, 0)
		if h == 0 {
			ready <- false
			return
		}
		ok, _, _ := setThreadDesktop.Call(h)
		if ok == 0 {
			closeDesktop.Call(h)
			ready <- false
			return
		}
		ready <- true
		for {
			select {
			case fn := <-d.jobs:
				fn()
			case <-d.quit:
				closeDesktop.Call(h)
				return
			}
		}
	}()
	if !<-ready {
		return nil
	}
	var w, h int
	var ok bool
	if !d.run(func() { w, h, ok = d.captureLocked() }) {
		return nil
	}
	if !ok || w == 0 || h == 0 {
		d.close()
		return nil
	}
	return d
}

func (d *ds) run(fn func()) bool {
	done := make(chan struct{})
	select {
	case d.jobs <- func() {
		fn()
		close(done)
	}:
	case <-d.quit:
		return false
	}
	<-done
	return true
}

func (d *ds) close() {
	d.closeOnce.Do(func() { close(d.quit) })
}

func zs() (int, int) {
	w, _, _ := getSystemMetrics.Call(smCXScreen)
	h, _, _ := getSystemMetrics.Call(smCYScreen)
	return int(w), int(h)
}

func (d *ds) size() (int, int, bool) {
	var w, h int
	d.run(func() { w, h = zs() })
	return w, h, w > 0 && h > 0
}

func (d *ds) withFrame(fn func(int, int, []byte) error) error {
	d.captureMu.Lock()
	defer d.captureMu.Unlock()
	var w, h int
	var ok bool
	if !d.run(func() { w, h, ok = d.captureLocked() }) || !ok {
		return ecap
	}
	return fn(w, h, d.frame[:w*h*4])
}

func (d *ds) captureLocked() (int, int, bool) {
	w, h := zs()
	if w <= 0 || h <= 0 {
		return 0, 0, false
	}
	hdcScreen, _, _ := getDC.Call(0)
	if hdcScreen == 0 {
		return 0, 0, false
	}
	defer releaseDC.Call(0, hdcScreen)
	hdcMem, _, _ := createCompatibleDC.Call(hdcScreen)
	if hdcMem == 0 {
		return 0, 0, false
	}
	defer deleteDC.Call(hdcMem)
	hbmp, _, _ := createCompatibleBitmap.Call(hdcScreen, uintptr(w), uintptr(h))
	if hbmp == 0 {
		return 0, 0, false
	}
	defer deleteObject.Call(hbmp)
	old, _, _ := selectObject.Call(hdcMem, hbmp)
	if old == 0 {
		return 0, 0, false
	}
	r, _, _ := bitBlt.Call(hdcMem, 0, 0, uintptr(w), uintptr(h), hdcScreen, 0, 0, srcCopy)
	selectObject.Call(hdcMem, old)
	if r == 0 {
		return 0, 0, false
	}
	need := w * h * 4
	if cap(d.frame) < need {
		d.frame = make([]byte, need)
	} else {
		d.frame = d.frame[:need]
	}
	bmi := bitmapInfoHeader{
		Size:        40,
		Width:       int32(w),
		Height:      -int32(h),
		Planes:      1,
		BitCount:    32,
		Compression: 0,
	}
	rows, _, _ := getDIBits.Call(hdcMem, hbmp, 0, uintptr(h), uintptr(unsafe.Pointer(&d.frame[0])), uintptr(unsafe.Pointer(&bmi)), dibRGBColors)
	if rows == 0 {
		return 0, 0, false
	}
	return w, h, true
}

func (d *ds) key(keysym uint32, down bool) {
	d.run(func() { d.keyLocked(keysym, down) })
}

func (d *ds) pointer(mask uint8, x, y int) {
	d.run(func() { d.pointerLocked(mask, x, y) })
}

func (d *ds) wheel(x, y int, delta int32) {
	d.run(func() {
		nx, ny := absolutePoint(x, y)
		d.sendMouseLocked(nx, ny, 0, mouseMove|mouseAbsolute)
		d.sendMouseLocked(0, 0, uint32(delta), mouseWheel)
	})
}

func absolutePoint(x, y int) (int32, int32) {
	sw, sh := zs()
	if sw < 2 {
		sw = 2
	}
	if sh < 2 {
		sh = 2
	}
	if x < 0 {
		x = 0
	}
	if y < 0 {
		y = 0
	}
	if x >= sw {
		x = sw - 1
	}
	if y >= sh {
		y = sh - 1
	}
	return int32(uint32(x) * 65535 / uint32(sw-1)), int32(uint32(y) * 65535 / uint32(sh-1))
}

func (d *ds) keyLocked(keysym uint32, down bool) {
	if klog != nil {
		klog.recordInjected(keysym, down)
	}
	if keysym == 0xffe1 || keysym == 0xffe2 {
		d.shiftDown = down
	}
	if vk, ok := spk[keysym]; ok {
		d.sendVKLocked(vk, down)
		return
	}
	if keysym >= 0xffbe && keysym <= 0xffc9 {
		d.sendVKLocked(uint16(0x70+keysym-0xffbe), down)
		return
	}
	if keysym >= 0x20 && keysym <= 0x7e {
		r, _, _ := vkKeyScanW.Call(uintptr(keysym))
		if uint16(r) == 0xffff {
			return
		}
		vk := uint16(r & 0xff)
		shift := uint8((r >> 8) & 0xff)
		if down {
			if shift&1 != 0 && !d.shiftDown && !d.syncedShift[vk] {
				d.syncedShift[vk] = true
				d.sendVKLocked(vkLShift, true)
			}
			d.sendVKLocked(vk, true)
			return
		}
		d.sendVKLocked(vk, false)
		if d.syncedShift[vk] {
			delete(d.syncedShift, vk)
			d.sendVKLocked(vkLShift, false)
		}
		return
	}
	if keysym >= 0xa0 && keysym <= 0xff {
		d.sendUnicodeLocked(rune(keysym), down)
		return
	}
	if keysym&0xff000000 == 0x01000000 {
		d.sendUnicodeLocked(rune(keysym&0x10ffff), down)
	}
}

func (d *ds) sendVKLocked(vk uint16, down bool) {
	flags := uint32(0)
	if !down {
		flags |= keyEventKeyUp
	}
	if extendedKey(vk) {
		flags |= keyEventExtended
	}
	d.sendKeyboardLocked(vk, 0, flags)
}

func (d *ds) sendUnicodeLocked(cp rune, down bool) {
	if cp > 0xffff {
		hi, lo := utf16.EncodeRune(cp)
		d.sendUnicodeChar(uint16(hi), down)
		d.sendUnicodeChar(uint16(lo), down)
		return
	}
	d.sendUnicodeChar(uint16(cp), down)
}

func (d *ds) sendUnicodeChar(c uint16, down bool) {
	flags := uint32(keyEventUnicode)
	if !down {
		flags |= keyEventKeyUp
	}
	d.sendKeyboardLocked(0, c, flags)
}

func (d *ds) sendKeyboardLocked(vk, scan uint16, flags uint32) {
	var in input
	in.Type = inputKeyboard
	ki := (*keyboardInput)(unsafe.Pointer(&in.Mi))
	ki.Vk = vk
	ki.Scan = scan
	ki.Flags = flags
	sendInput.Call(1, uintptr(unsafe.Pointer(&in)), unsafe.Sizeof(in))
}

func (d *ds) pointerLocked(mask uint8, x, y int) {
	nx, ny := absolutePoint(x, y)
	d.sendMouseLocked(nx, ny, 0, mouseMove|mouseAbsolute)
	prev := d.buttons
	changed := prev ^ mask
	if changed&1 != 0 {
		if mask&1 != 0 {
			d.sendMouseLocked(0, 0, 0, mouseLeftDown)
		} else {
			d.sendMouseLocked(0, 0, 0, mouseLeftUp)
		}
	}
	if changed&2 != 0 {
		if mask&2 != 0 {
			d.sendMouseLocked(0, 0, 0, mouseMiddleDown)
		} else {
			d.sendMouseLocked(0, 0, 0, mouseMiddleUp)
		}
	}
	if changed&4 != 0 {
		if mask&4 != 0 {
			d.sendMouseLocked(0, 0, 0, mouseRightDown)
		} else {
			d.sendMouseLocked(0, 0, 0, mouseRightUp)
		}
	}
	if mask&8 != 0 && prev&8 == 0 {
		d.sendMouseLocked(0, 0, 120, mouseWheel)
	}
	if mask&16 != 0 && prev&16 == 0 {
		delta := int32(-120)
		d.sendMouseLocked(0, 0, uint32(delta), mouseWheel)
	}
	if changed&32 != 0 {
		if mask&32 != 0 {
			d.sendMouseLocked(0, 0, mouseXButton1, mouseXDown)
		} else {
			d.sendMouseLocked(0, 0, mouseXButton1, mouseXUp)
		}
	}
	if changed&64 != 0 {
		if mask&64 != 0 {
			d.sendMouseLocked(0, 0, mouseXButton2, mouseXDown)
		} else {
			d.sendMouseLocked(0, 0, mouseXButton2, mouseXUp)
		}
	}
	d.buttons = mask
}

func (d *ds) sendMouseLocked(dx, dy int32, data uint32, flags uint32) {
	var in input
	in.Type = inputMouse
	in.Mi.Dx = dx
	in.Mi.Dy = dy
	in.Mi.MouseData = data
	in.Mi.Flags = flags
	sendInput.Call(1, uintptr(unsafe.Pointer(&in)), unsafe.Sizeof(in))
}

func extendedKey(vk uint16) bool {
	switch vk {
	case 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
		0x2c, 0x2d, 0x2e, 0x5b, 0x5c, 0x5d, 0x6f, 0x90, 0xa3, 0xa5:
		return true
	}
	return false
}

var spk = map[uint32]uint16{
	0xff08: 0x08,
	0xff09: 0x09,
	0xff0d: 0x0d,
	0xff1b: 0x1b,
	0xffff: 0x2e,
	0xff50: 0x24,
	0xff57: 0x23,
	0xff55: 0x21,
	0xff56: 0x22,
	0xff51: 0x25,
	0xff52: 0x26,
	0xff53: 0x27,
	0xff54: 0x28,
	0xff63: 0x2d,
	0xffe1: 0xa0,
	0xffe2: 0xa1,
	0xffe3: 0xa2,
	0xffe4: 0xa3,
	0xffe9: 0xa4,
	0xffea: 0xa5,
	0xffeb: 0x5b,
	0xffec: 0x5c,
	0xffe5: 0x14,
	0xff67: 0x5d,
	0xff61: 0x2c,
	0xff14: 0x91,
	0xff13: 0x13,
	0xff7f: 0x90,
	0xff8d: 0x0d,
	0xffaa: 0x6a,
	0xffab: 0x6b,
	0xffad: 0x6d,
	0xffae: 0x6e,
	0xffaf: 0x6f,
	0xffb0: 0x60,
	0xffb1: 0x61,
	0xffb2: 0x62,
	0xffb3: 0x63,
	0xffb4: 0x64,
	0xffb5: 0x65,
	0xffb6: 0x66,
	0xffb7: 0x67,
	0xffb8: 0x68,
	0xffb9: 0x69,
}
