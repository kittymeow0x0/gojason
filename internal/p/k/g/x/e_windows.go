package x

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"time"
)

type pf struct {
	bpp       uint8
	depth     uint8
	bigEndian uint8
	trueColor uint8
	rMax      uint16
	gMax      uint16
	bMax      uint16
	rShift    uint8
	gShift    uint8
	bShift    uint8
}

var dpf = pf{32, 24, 0, 1, 255, 255, 255, 16, 8, 0}

type vs struct {
	ln     net.Listener
	d      *ds
	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
}

func vn(ln net.Listener, d *ds) *vs {
	s := &vs{ln: ln, d: d, conns: make(map[net.Conn]struct{})}
	go s.accept()
	return s
}

func (s *vs) accept() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			c.Close()
			return
		}
		s.conns[c] = struct{}{}
		s.mu.Unlock()
		go s.handle(c)
	}
}

func (s *vs) close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.ln.Close()
	for c := range s.conns {
		c.Close()
	}
	s.mu.Unlock()
}

func (s *vs) remove(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

func vl() (net.Listener, int) {
	start := 5900
	if v := os.Getenv(portEnv); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n < 65536 {
			start = n
		}
	}
	for port := start; port < 65536 && port < start+32; port++ {
		ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
		if err == nil {
			return ln, port
		}
	}
	return nil, 0
}

func vp(port int) bool {
	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 2*time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	br := bufio.NewReader(conn)
	banner := make([]byte, 12)
	if _, err := io.ReadFull(br, banner); err != nil {
		return false
	}
	if string(banner) != "RFB 003.008\n" {
		return false
	}
	if _, err := conn.Write([]byte("RFB 003.008\n")); err != nil {
		return false
	}
	n, err := br.ReadByte()
	if err != nil || n == 0 {
		return false
	}
	types := make([]byte, int(n))
	if _, err := io.ReadFull(br, types); err != nil {
		return false
	}
	none := false
	for _, t := range types {
		if t == 1 {
			none = true
		}
	}
	if !none {
		return false
	}
	if _, err := conn.Write([]byte{1}); err != nil {
		return false
	}
	res := make([]byte, 4)
	if _, err := io.ReadFull(br, res); err != nil {
		return false
	}
	if binary.BigEndian.Uint32(res) != 0 {
		return false
	}
	if _, err := conn.Write([]byte{1}); err != nil {
		return false
	}
	init := make([]byte, 24)
	if _, err := io.ReadFull(br, init); err != nil {
		return false
	}
	w := binary.BigEndian.Uint16(init[0:2])
	h := binary.BigEndian.Uint16(init[2:4])
	nameLen := binary.BigEndian.Uint32(init[20:24])
	if w == 0 || h == 0 || nameLen > 1024 {
		return false
	}
	if nameLen > 0 {
		name := make([]byte, nameLen)
		if _, err := io.ReadFull(br, name); err != nil {
			return false
		}
	}
	return true
}

func vw(port int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if vp(port) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func (s *vs) handle(conn net.Conn) {
	defer func() {
		s.remove(conn)
		conn.Close()
	}()
	br := bufio.NewReader(conn)
	if _, err := conn.Write([]byte("RFB 003.008\n")); err != nil {
		return
	}
	ver := make([]byte, 12)
	if _, err := io.ReadFull(br, ver); err != nil {
		return
	}
	vs := string(ver)
	if vs == "RFB 003.003\n" {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], 1)
		if _, err := conn.Write(b[:]); err != nil {
			return
		}
	} else {
		if _, err := conn.Write([]byte{1, 1}); err != nil {
			return
		}
		choice := make([]byte, 1)
		if _, err := io.ReadFull(br, choice); err != nil {
			return
		}
		if choice[0] != 1 {
			return
		}
		if vs != "RFB 003.007\n" {
			if _, err := conn.Write([]byte{0, 0, 0, 0}); err != nil {
				return
			}
		}
	}
	shared := make([]byte, 1)
	if _, err := io.ReadFull(br, shared); err != nil {
		return
	}
	w, h, ok := s.d.size()
	if !ok {
		return
	}
	pf := dpf
	hdr := make([]byte, 24)
	binary.BigEndian.PutUint16(hdr[0:2], uint16(w))
	binary.BigEndian.PutUint16(hdr[2:4], uint16(h))
	pfb := epx(pf)
	copy(hdr[4:20], pfb[:])
	name := dq("7352445c435847")
	binary.BigEndian.PutUint32(hdr[20:24], uint32(len(name)))
	if _, err := conn.Write(hdr); err != nil {
		return
	}
	if _, err := conn.Write([]byte(name)); err != nil {
		return
	}
	var scratch []byte
	for {
		typ, err := br.ReadByte()
		if err != nil {
			return
		}
		switch typ {
		case 0:
			var buf [19]byte
			if _, err := io.ReadFull(br, buf[:]); err != nil {
				return
			}
			if npf, ok := dpx(buf[3:19]); ok {
				pf = npf
			}
		case 2:
			var buf [3]byte
			if _, err := io.ReadFull(br, buf[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(buf[1:3]))
			if _, err := io.CopyN(io.Discard, br, int64(n)*4); err != nil {
				return
			}
		case 3:
			var buf [9]byte
			if _, err := io.ReadFull(br, buf[:]); err != nil {
				return
			}
			rx := int(binary.BigEndian.Uint16(buf[1:3]))
			ry := int(binary.BigEndian.Uint16(buf[3:5]))
			rw := int(binary.BigEndian.Uint16(buf[5:7]))
			rh := int(binary.BigEndian.Uint16(buf[7:9]))
			if err := s.supd(conn, pf, rx, ry, rw, rh, &scratch); err != nil {
				return
			}
		case 4:
			var buf [7]byte
			if _, err := io.ReadFull(br, buf[:]); err != nil {
				return
			}
			keysym := binary.BigEndian.Uint32(buf[3:7])
			s.d.key(keysym, buf[0] != 0)
		case 5:
			var buf [5]byte
			if _, err := io.ReadFull(br, buf[:]); err != nil {
				return
			}
			x := int(binary.BigEndian.Uint16(buf[1:3]))
			y := int(binary.BigEndian.Uint16(buf[3:5]))
			s.d.pointer(buf[0], x, y)
		case 6:
			var buf [7]byte
			if _, err := io.ReadFull(br, buf[:]); err != nil {
				return
			}
			n := binary.BigEndian.Uint32(buf[3:7])
			if _, err := io.CopyN(io.Discard, br, int64(n)); err != nil {
				return
			}
		default:
			return
		}
	}
}

func epx(pf pf) [16]byte {
	var b [16]byte
	b[0] = pf.bpp
	b[1] = pf.depth
	b[2] = pf.bigEndian
	b[3] = pf.trueColor
	binary.BigEndian.PutUint16(b[4:6], pf.rMax)
	binary.BigEndian.PutUint16(b[6:8], pf.gMax)
	binary.BigEndian.PutUint16(b[8:10], pf.bMax)
	b[10] = pf.rShift
	b[11] = pf.gShift
	b[12] = pf.bShift
	return b
}

func dpx(b []byte) (pf, bool) {
	pf := pf{
		bpp:       b[0],
		depth:     b[1],
		bigEndian: b[2],
		trueColor: b[3],
		rMax:      binary.BigEndian.Uint16(b[4:6]),
		gMax:      binary.BigEndian.Uint16(b[6:8]),
		bMax:      binary.BigEndian.Uint16(b[8:10]),
		rShift:    b[10],
		gShift:    b[11],
		bShift:    b[12],
	}
	if pf.bpp != 8 && pf.bpp != 16 && pf.bpp != 32 {
		return pf, false
	}
	if pf.trueColor == 0 {
		return pf, false
	}
	if int(pf.rShift) >= int(pf.bpp) || int(pf.gShift) >= int(pf.bpp) || int(pf.bShift) >= int(pf.bpp) {
		return pf, false
	}
	if pf.rMax == 0 || pf.gMax == 0 || pf.bMax == 0 {
		return pf, false
	}
	return pf, true
}

func rbg(pf pf) bool {
	return pf.bpp == 32 && pf.bigEndian == 0 && pf.trueColor == 1 &&
		pf.rMax == 255 && pf.gMax == 255 && pf.bMax == 255 &&
		pf.rShift == 16 && pf.gShift == 8 && pf.bShift == 0
}

func (s *vs) supd(conn net.Conn, pf pf, rx, ry, rw, rh int, scratch *[]byte) error {
	return s.d.withFrame(func(fw, fh int, src []byte) error {
		if rx < 0 {
			rx = 0
		}
		if ry < 0 {
			ry = 0
		}
		if rw <= 0 {
			rw = fw
		}
		if rh <= 0 {
			rh = fh
		}
		if rx >= fw || ry >= fh {
			return nil
		}
		if rw > fw-rx {
			rw = fw - rx
		}
		if rh > fh-ry {
			rh = fh - ry
		}
		var hdr [16]byte
		binary.BigEndian.PutUint16(hdr[2:4], 1)
		binary.BigEndian.PutUint16(hdr[4:6], uint16(rx))
		binary.BigEndian.PutUint16(hdr[6:8], uint16(ry))
		binary.BigEndian.PutUint16(hdr[8:10], uint16(rw))
		binary.BigEndian.PutUint16(hdr[10:12], uint16(rh))
		if rbg(pf) && rx == 0 && ry == 0 && rw == fw && rh == fh {
			if _, err := conn.Write(hdr[:]); err != nil {
				return err
			}
			_, err := conn.Write(src[:fw*fh*4])
			return err
		}
		bpp := int(pf.bpp) / 8
		need := rw * rh * bpp
		b := (*scratch)[:0]
		if cap(b) < need {
			b = make([]byte, 0, need)
		}
		for row := range rh {
			base := ((ry+row)*fw + rx) * 4
			if rbg(pf) {
				b = append(b, src[base:base+rw*4]...)
				continue
			}
			for col := range rw {
				o := base + col*4
				bl := uint64(src[o])
				g := uint64(src[o+1])
				r := uint64(src[o+2])
				val := (r*uint64(pf.rMax)/255)<<pf.rShift |
					(g*uint64(pf.gMax)/255)<<pf.gShift |
					(bl*uint64(pf.bMax)/255)<<pf.bShift
				if pf.bigEndian != 0 {
					for i := range bpp {
						b = append(b, byte(val>>(8*(bpp-1-i))))
					}
				} else {
					for i := range bpp {
						b = append(b, byte(val>>(8*i)))
					}
				}
			}
		}
		*scratch = b
		if _, err := conn.Write(hdr[:]); err != nil {
			return err
		}
		_, err := conn.Write(b)
		return err
	})
}
