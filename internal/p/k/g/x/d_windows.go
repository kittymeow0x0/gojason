package x

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
	"time"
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
	focusWin    uintptr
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
	for range 40 {
		var w, h int
		var ok bool
		if !d.run(func() { w, h, ok = d.captureLocked() }) {
			break
		}
		if ok && w > 0 && h > 0 {
			return d
		}
		time.Sleep(500 * time.Millisecond)
	}
	d.close()
	return nil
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
	patBlt.Call(hdcMem, 0, 0, uintptr(w), uintptr(h), blackness)
	drawWindows(hdcScreen, hdcMem, w, h)
	selectObject.Call(hdcMem, old)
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

func drawWindows(hdcScreen, hdcMem uintptr, w, h int) {
	hdcWin, _, _ := createCompatibleDC.Call(hdcScreen)
	if hdcWin == 0 {
		return
	}
	defer deleteDC.Call(hdcWin)
	hwnd, _, _ := getTopWindow.Call(0)
	if hwnd != 0 {
		hwnd, _, _ = getWindow.Call(hwnd, gwHwndLast)
	}
	for hwnd != 0 {
		vis, _, _ := isWindowVisible.Call(hwnd)
		if vis != 0 {
			var rc winRect
			ok, _, _ := getWindowRect.Call(hwnd, uintptr(unsafe.Pointer(&rc)))
			rw := int(rc.Right - rc.Left)
			rh := int(rc.Bottom - rc.Top)
			if ok != 0 && rw > 0 && rh > 0 {
				hbmp, _, _ := createCompatibleBitmap.Call(hdcScreen, uintptr(rw), uintptr(rh))
				if hbmp != 0 {
					old, _, _ := selectObject.Call(hdcWin, hbmp)
					if old != 0 {
						pw, _, _ := printWindow.Call(hwnd, hdcWin, pwRenderFullContent)
						if pw == 0 {
							printWindow.Call(hwnd, hdcWin, 0)
						}
						dx, dy := int(rc.Left), int(rc.Top)
						sx, sy, cw, ch := 0, 0, rw, rh
						if dx < 0 {
							sx = -dx
							cw += dx
							dx = 0
						}
						if dy < 0 {
							sy = -dy
							ch += dy
							dy = 0
						}
						if dx+cw > w {
							cw = w - dx
						}
						if dy+ch > h {
							ch = h - dy
						}
						if cw > 0 && ch > 0 {
							bitBlt.Call(hdcMem, uintptr(dx), uintptr(dy), uintptr(cw), uintptr(ch), hdcWin, uintptr(sx), uintptr(sy), srcCopy)
						}
						selectObject.Call(hdcWin, old)
					}
					deleteObject.Call(hbmp)
				}
			}
		}
		hwnd, _, _ = getWindow.Call(hwnd, gwHwndPrev)
	}
}

func (d *ds) key(keysym uint32, down bool) {
	d.run(func() { d.keyLocked(keysym, down) })
}

func (d *ds) pointer(mask uint8, x, y int) {
	d.run(func() { d.pointerLocked(mask, x, y) })
}

func (d *ds) wheel(x, y int, delta int32) {
	d.run(func() { d.wheelLocked(x, y, delta) })
}

func (d *ds) wheelLocked(x, y int, delta int32) {
	hwnd := d.windowAt(x, y)
	if hwnd == 0 {
		return
	}
	wp := uintptr(uint32(uint16(delta))<<16) | d.mouseState(d.buttons)
	lp := mouseLParam(point{X: int32(x), Y: int32(y)})
	postMessageW.Call(hwnd, wmMouseWheel, wp, lp)
}

func (d *ds) keyLocked(keysym uint32, down bool) {
	if klog != nil {
		klog.recordInjected(keysym, down)
	}
	if keysym == 0xffe1 || keysym == 0xffe2 {
		d.shiftDown = down
	}
	if vk, ok := spk[keysym]; ok {
		d.postKey(vk, down)
		return
	}
	if keysym >= 0xffbe && keysym <= 0xffc9 {
		d.postKey(uint16(0x70+keysym-0xffbe), down)
		return
	}
	if keysym >= 0x20 && keysym <= 0x7e {
		if down {
			d.postChar(uint16(keysym))
		}
		return
	}
	if keysym >= 0xa0 && keysym <= 0xff {
		if down {
			d.postChar(uint16(keysym))
		}
		return
	}
	if keysym&0xff000000 == 0x01000000 {
		if down {
			cp := rune(keysym & 0x10ffff)
			if cp > 0xffff {
				hi, lo := utf16.EncodeRune(cp)
				d.postChar(uint16(hi))
				d.postChar(uint16(lo))
			} else {
				d.postChar(uint16(cp))
			}
		}
	}
}

func (d *ds) postKey(vk uint16, down bool) {
	hwnd := d.keyboardTarget()
	if hwnd == 0 {
		return
	}
	scan, _, _ := mapVirtualKeyW.Call(uintptr(vk), 0)
	lp := uintptr(1) | (uintptr(scan&0xff) << 16)
	if extendedKey(vk) {
		lp |= 1 << 24
	}
	msg := uintptr(wmKeyDown)
	if !down {
		lp |= 1 << 30
		lp |= 1 << 31
		msg = wmKeyUp
	}
	postMessageW.Call(hwnd, msg, uintptr(vk), lp)
}

func (d *ds) postChar(c uint16) {
	hwnd := d.keyboardTarget()
	if hwnd == 0 {
		return
	}
	postMessageW.Call(hwnd, wmChar, uintptr(c), 1)
}

func validWindow(hwnd uintptr) bool {
	r, _, _ := isWindow.Call(hwnd)
	return r != 0
}

func (d *ds) keyboardTarget() uintptr {
	if d.focusWin != 0 && validWindow(d.focusWin) {
		return focusedWindow(d.focusWin)
	}
	hwnd, _, _ := getTopWindow.Call(0)
	for hwnd != 0 {
		vis, _, _ := isWindowVisible.Call(hwnd)
		if vis != 0 {
			var rc winRect
			ok, _, _ := getWindowRect.Call(hwnd, uintptr(unsafe.Pointer(&rc)))
			if ok != 0 && rc.Right > rc.Left && rc.Bottom > rc.Top {
				d.focusWin = hwnd
				return focusedWindow(hwnd)
			}
		}
		hwnd, _, _ = getWindow.Call(hwnd, gwHwndNext)
	}
	return 0
}

func focusedWindow(hwnd uintptr) uintptr {
	var pid uint32
	tid, _, _ := getWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
	if tid != 0 {
		var gi guiThreadInfo
		gi.CbSize = uint32(unsafe.Sizeof(gi))
		r, _, _ := getGUIThreadInfo.Call(tid, uintptr(unsafe.Pointer(&gi)))
		if r != 0 {
			if gi.HwndFocus != 0 && validWindow(gi.HwndFocus) {
				return gi.HwndFocus
			}
			if gi.HwndActive != 0 && validWindow(gi.HwndActive) {
				return gi.HwndActive
			}
		}
	}
	child, _, _ := getWindow.Call(hwnd, gwChild)
	for child != 0 {
		if vis, _, _ := isWindowVisible.Call(child); vis != 0 {
			return focusedWindow(child)
		}
		child, _, _ = getWindow.Call(child, gwHwndNext)
	}
	return hwnd
}

func (d *ds) pointerLocked(mask uint8, x, y int) {
	hwnd := d.windowAt(x, y)
	if hwnd == 0 {
		return
	}
	pt := clientPoint(hwnd, x, y)
	prev := d.buttons
	changed := prev ^ mask
	if changed != 0 && mask != 0 {
		d.focusWin = hwnd
	}
	wp := d.mouseState(mask)
	lp := mouseLParam(pt)
	postMessageW.Call(hwnd, wmMouseMove, wp, lp)
	if changed&1 != 0 {
		if mask&1 != 0 {
			postMessageW.Call(hwnd, wmLButtonDown, wp, lp)
		} else {
			postMessageW.Call(hwnd, wmLButtonUp, wp, lp)
		}
	}
	if changed&2 != 0 {
		if mask&2 != 0 {
			postMessageW.Call(hwnd, wmMButtonDown, wp, lp)
		} else {
			postMessageW.Call(hwnd, wmMButtonUp, wp, lp)
		}
	}
	if changed&4 != 0 {
		if mask&4 != 0 {
			postMessageW.Call(hwnd, wmRButtonDown, wp, lp)
		} else {
			postMessageW.Call(hwnd, wmRButtonUp, wp, lp)
		}
	}
	if mask&8 != 0 && prev&8 == 0 {
		d.wheelLocked(x, y, 120)
	}
	if mask&16 != 0 && prev&16 == 0 {
		d.wheelLocked(x, y, -120)
	}
	if changed&32 != 0 {
		xwp := wp | (1 << 16)
		if mask&32 != 0 {
			postMessageW.Call(hwnd, wmXButtonDown, xwp, lp)
		} else {
			postMessageW.Call(hwnd, wmXButtonUp, xwp, lp)
		}
	}
	if changed&64 != 0 {
		xwp := wp | (2 << 16)
		if mask&64 != 0 {
			postMessageW.Call(hwnd, wmXButtonDown, xwp, lp)
		} else {
			postMessageW.Call(hwnd, wmXButtonUp, xwp, lp)
		}
	}
	d.buttons = mask
}

func (d *ds) mouseState(mask uint8) uintptr {
	var wp uintptr
	if mask&1 != 0 {
		wp |= mkLButton
	}
	if mask&2 != 0 {
		wp |= mkMButton
	}
	if mask&4 != 0 {
		wp |= mkRButton
	}
	if mask&32 != 0 {
		wp |= mkXButton1
	}
	if mask&64 != 0 {
		wp |= mkXButton2
	}
	if d.shiftDown {
		wp |= mkShift
	}
	return wp
}

func mouseLParam(pt point) uintptr {
	return uintptr(uint16(pt.X)) | uintptr(uint16(pt.Y))<<16
}

func clientPoint(hwnd uintptr, x, y int) point {
	pt := point{X: int32(x), Y: int32(y)}
	screenToClient.Call(hwnd, uintptr(unsafe.Pointer(&pt)))
	return pt
}

func (d *ds) windowAt(x, y int) uintptr {
	hwnd, _, _ := getTopWindow.Call(0)
	for hwnd != 0 {
		if vis, _, _ := isWindowVisible.Call(hwnd); vis != 0 {
			if inWindow(hwnd, x, y) {
				return deepestChild(hwnd, x, y)
			}
		}
		hwnd, _, _ = getWindow.Call(hwnd, gwHwndNext)
	}
	return 0
}

func deepestChild(parent uintptr, x, y int) uintptr {
	child, _, _ := getWindow.Call(parent, gwChild)
	for child != 0 {
		if vis, _, _ := isWindowVisible.Call(child); vis != 0 {
			if inWindow(child, x, y) {
				return deepestChild(child, x, y)
			}
		}
		child, _, _ = getWindow.Call(child, gwHwndNext)
	}
	return parent
}

func inWindow(hwnd uintptr, x, y int) bool {
	var rc winRect
	ok, _, _ := getWindowRect.Call(hwnd, uintptr(unsafe.Pointer(&rc)))
	if ok == 0 {
		return false
	}
	return x >= int(rc.Left) && x < int(rc.Right) && y >= int(rc.Top) && y < int(rc.Bottom)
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
