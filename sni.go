package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"
)

// Ports where the server speaks first. The client sends nothing, so there is
// no ClientHello to read and these tunnels are not checked.
var serverFirst = map[string]bool{"21": true, "22": true, "25": true, "110": true, "143": true, "587": true, "3306": true}

// sniGate reads the client's first TLS record without decrypting anything and
// checks that its server name is the host the CONNECT was authorized for.
// It returns the bytes it consumed (to send upstream first) and whether the
// tunnel may continue. Learn mode, IP-literal hosts and server-first ports are
// not checked. Anything that does not start like TLS passes through unchanged.
func (p *Proxy) sniGate(conn net.Conn, buf *bufio.Reader, client, host, port string) ([]byte, bool) {
	mode := Mode(p.ConfigDir)
	if mode == "learn" || serverFirst[port] {
		return nil, true
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil, true
	}
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	defer conn.SetReadDeadline(time.Time{})

	problem := ""
	rec, isTLS, err := readHello(buf)
	switch {
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed):
		return nil, false // the client gave up; nothing to judge or log
	case err != nil:
		problem = "no TLS hello: " + err.Error()
	case !isTLS:
		return nil, true
	default:
		name, perr := parseSNI(rec)
		switch {
		case perr != nil:
			problem = "unreadable TLS hello: " + perr.Error()
		case name == "":
			problem = "TLS hello has no server name"
		case normalize(name) != normalize(host):
			problem = fmt.Sprintf("TLS server name %q does not match %s", name, host)
		}
	}
	if problem == "" {
		return rec, true
	}
	ev := Event{Time: time.Now().UTC(), Client: client, Host: normalize(host), Port: port}
	if mode == "audit" {
		ev.Decision, ev.Reason = "audit", "would be denied: "+problem
		p.record(ev)
		return rec, true
	}
	ev.Decision, ev.Reason = "deny", problem
	p.record(ev)
	return nil, false
}

// readHello reads the first TLS record if the client starts with a handshake.
func readHello(r *bufio.Reader) (rec []byte, isTLS bool, err error) {
	b, err := r.Peek(1)
	if err != nil {
		return nil, false, err
	}
	if b[0] != 0x16 {
		return nil, false, nil
	}
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, true, err
	}
	n := int(hdr[3])<<8 | int(hdr[4])
	if hdr[1] != 3 || n == 0 || n > 16384 {
		return nil, true, errors.New("bad record header")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, true, err
	}
	return append(hdr, body...), true, nil
}

type bytesReader struct {
	b   []byte
	bad bool
}

func (r *bytesReader) take(n int) []byte {
	if r.bad || n < 0 || n > len(r.b) {
		r.bad, r.b = true, nil
		return nil
	}
	x := r.b[:n]
	r.b = r.b[n:]
	return x
}

func (r *bytesReader) u8() int {
	if x := r.take(1); x != nil {
		return int(x[0])
	}
	return 0
}

func (r *bytesReader) u16() int {
	if x := r.take(2); x != nil {
		return int(x[0])<<8 | int(x[1])
	}
	return 0
}

// parseSNI returns the server name in a TLS ClientHello record, or "" if the
// hello has none. It reads the whole message and refuses anything malformed.
func parseSNI(rec []byte) (string, error) {
	if len(rec) < 9 || rec[0] != 0x16 || rec[5] != 1 {
		return "", errors.New("not a ClientHello")
	}
	n := int(rec[6])<<16 | int(rec[7])<<8 | int(rec[8])
	body := rec[9:]
	if n > len(body) {
		return "", errors.New("ClientHello spans several records")
	}
	r := &bytesReader{b: body[:n]}
	r.take(34)      // version and random
	r.take(r.u8())  // session id
	r.take(r.u16()) // cipher suites
	r.take(r.u8())  // compression methods
	if r.bad {
		return "", errors.New("truncated")
	}
	if len(r.b) == 0 {
		return "", nil // no extensions at all
	}
	exts := &bytesReader{b: r.take(r.u16())}
	if r.bad || len(r.b) != 0 {
		return "", errors.New("bad extensions length")
	}
	name, found := "", false
	for len(exts.b) > 0 && !exts.bad {
		typ := exts.u16()
		data := exts.take(exts.u16())
		if typ != 0 {
			continue
		}
		if found {
			return "", errors.New("duplicate server_name")
		}
		found = true
		lr := &bytesReader{b: data}
		list := &bytesReader{b: lr.take(lr.u16())}
		for len(list.b) > 0 && !list.bad {
			kind := list.u8()
			v := list.take(list.u16())
			if kind == 0 && name == "" {
				name = string(v)
			}
		}
		if lr.bad || list.bad || len(lr.b) != 0 {
			return "", errors.New("bad server_name")
		}
	}
	if exts.bad {
		return "", errors.New("bad extension")
	}
	if strings.ContainsAny(name, " \x00/") {
		return "", errors.New("bad server name")
	}
	return name, nil
}
