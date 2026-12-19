package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"sync"
)

const (
	tunSafeHeaderSize = 2
	tunSafeNormalType = uint8(0b00)
	tunSafeDataType   = uint8(0b10)

	wgDataPrefix     = 4
	wgDataHeaderSize = 16
	wgDataPrefixSize = 8
)

type tunSafeState struct {
	sendPrefix []byte
	sendCount  uint64
	recvPrefix []byte
	recvCount  uint64
}

func newTunSafeState() *tunSafeState {
	return &tunSafeState{
		sendPrefix: make([]byte, wgDataPrefixSize),
		recvPrefix: make([]byte, wgDataPrefixSize),
	}
}

func (ts *tunSafeState) wgToTunSafe(wgPacket []byte) []byte {
	if len(wgPacket) < wgDataHeaderSize {
		return ts.wgToTunSafeNormal(wgPacket)
	}
	wgPrefix := wgPacket[:wgDataPrefixSize]
	var wgCount uint64
	_ = binary.Read(bytes.NewReader(wgPacket[wgDataPrefixSize:wgDataHeaderSize]), binary.LittleEndian, &wgCount)

	if bytes.Equal(wgPrefix, ts.sendPrefix) && wgCount == ts.sendCount+1 {
		ts.sendCount++
		return ts.wgToTunSafeData(wgPacket)
	}
	if wgPacket[0] == wgDataPrefix {
		copy(ts.sendPrefix, wgPrefix)
		ts.sendCount = wgCount
	}
	return ts.wgToTunSafeNormal(wgPacket)
}

func (ts *tunSafeState) wgToTunSafeNormal(wgPacket []byte) []byte {
	n := len(wgPacket)
	res := make([]byte, n+tunSafeHeaderSize)
	res[0] = uint8(n >> 8)
	res[1] = uint8(n & 0xFF)
	copy(res[tunSafeHeaderSize:], wgPacket)
	return res
}

func (ts *tunSafeState) wgToTunSafeData(wgPacket []byte) []byte {
	n := len(wgPacket) - wgDataHeaderSize
	res := make([]byte, n+tunSafeHeaderSize)
	res[0] = uint8(tunSafeDataType<<6 | uint8(n>>8))
	res[1] = uint8(n & 0xFF)
	copy(res[tunSafeHeaderSize:], wgPacket[wgDataHeaderSize:])
	return res
}

func (ts *tunSafeState) onRecvPacket(t byte, wgPacket []byte) {
	if t == tunSafeNormalType && len(wgPacket) >= wgDataHeaderSize && wgPacket[0] == wgDataPrefix {
		copy(ts.recvPrefix, wgPacket[:wgDataPrefixSize])
		_ = binary.Read(bytes.NewReader(wgPacket[wgDataPrefixSize:wgDataHeaderSize]), binary.LittleEndian, &ts.recvCount)
	}
	ts.recvCount++
}

func (ts *tunSafeState) prepareWgPacket(t byte, payloadSize int) ([]byte, int, error) {
	switch t {
	case tunSafeNormalType:
		return make([]byte, payloadSize), 0, nil
	case tunSafeDataType:
		offset := wgDataHeaderSize
		pkt := make([]byte, payloadSize+offset)
		copy(pkt[:wgDataPrefixSize], ts.recvPrefix)
		binary.LittleEndian.PutUint64(pkt[wgDataPrefixSize:wgDataHeaderSize], ts.recvCount)
		return pkt, offset, nil
	default:
		return nil, 0, fmt.Errorf("unknown TunSafe type: %d", t)
	}
}

type FrameWriter struct {
	mu      sync.Mutex
	w       io.Writer
	tunsafe *tunSafeState
}

func NewFrameWriter(w io.Writer) *FrameWriter {
	return &FrameWriter{w: w, tunsafe: newTunSafeState()}
}

func (fw *FrameWriter) WritePacket(pkt []byte) error {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	_, err := fw.w.Write(fw.tunsafe.wgToTunSafe(pkt))
	return err
}

type FrameReader struct {
	mu      sync.Mutex
	r       io.Reader
	tunsafe *tunSafeState
}

func NewFrameReader(r io.Reader) *FrameReader {
	return &FrameReader{r: r, tunsafe: newTunSafeState()}
}

func (fr *FrameReader) ReadPacket(buf []byte) (int, error) {
	fr.mu.Lock()
	defer fr.mu.Unlock()
	var hdr [tunSafeHeaderSize]byte
	if _, err := io.ReadFull(fr.r, hdr[:]); err != nil {
		return 0, err
	}
	t := hdr[0] >> 6
	size := (int(hdr[0])&0x3F)<<8 | int(hdr[1])
	if size == 0 {
		return 0, fmt.Errorf("zero-length TunSafe frame")
	}
	wgPacket, offset, err := fr.tunsafe.prepareWgPacket(t, size)
	if err != nil {
		return 0, err
	}
	if _, err := io.ReadFull(fr.r, wgPacket[offset:]); err != nil {
		return 0, err
	}
	fr.tunsafe.onRecvPacket(t, wgPacket)
	if len(wgPacket) > len(buf) {
		return 0, fmt.Errorf("buffer too small: %d > %d", len(wgPacket), len(buf))
	}
	copy(buf, wgPacket)
	return len(wgPacket), nil
}