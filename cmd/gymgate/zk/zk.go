// Package zk decodes ZKTeco "legacy" TCP-framed packets. It has no external
// dependencies, so the attendance-event parser can be unit-tested with plain
// Go — no cgo, WinPcap SDK, or hardware required.
package zk

import (
	"bytes"
	"encoding/binary"
)

// Magic marks the start of a ZK TCP frame. The framing is:
//
//	50 50 82 7d | size(4,LE) | cmd(2,LE) | cksum(2) | session(2) | reply(2) | data...
//
// where size counts the command header (8 bytes) plus the data section.
var Magic = []byte{0x50, 0x50, 0x82, 0x7d}

const (
	// CmdRegEvent (CMD_REG_EVENT) is the real-time event the device pushes
	// when a user is read. This is the ONLY command we treat as an attendance
	// event — the vendor software also carries the PIN in CMD_PREPARE_DATA /
	// CMD_DATA attlog-download frames, which must be ignored.
	CmdRegEvent = 500 // 0x01f4

	headerSize   = 8 // magic(4) + size(4)
	commandBytes = 8 // cmd(2) + cksum(2) + session(2) + reply(2)
	maxFrameSize = 1024 * 1024
)

// EventParser incrementally decodes complete ZK frames from a TCP byte stream.
// It preserves partial frames between Feed calls and handles several frames in
// one call, which is required because TCP packet boundaries are not message
// boundaries.
type EventParser struct {
	buffer []byte
}

// Feed appends ordered TCP bytes and returns all complete attendance-event PINs
// decoded from them. Incomplete headers and frames remain buffered.
func (p *EventParser) Feed(data []byte) []string {
	if len(data) > 0 {
		p.buffer = append(p.buffer, data...)
	}

	var pins []string
	for {
		start := bytes.Index(p.buffer, Magic)
		if start < 0 {
			p.keepMagicPrefix()
			return pins
		}
		if start > 0 {
			p.buffer = p.buffer[start:]
		}
		if len(p.buffer) < headerSize {
			return pins
		}

		size := int(binary.LittleEndian.Uint32(p.buffer[4:8]))
		if size < commandBytes || size > maxFrameSize {
			p.buffer = p.buffer[1:]
			continue
		}

		frameSize := headerSize + size
		if len(p.buffer) < frameSize {
			return pins
		}

		frame := p.buffer[:frameSize]
		cmd := int(binary.LittleEndian.Uint16(frame[8:10]))
		if cmd == CmdRegEvent {
			if pin := leadingDigits(frame[headerSize+commandBytes:]); pin != "" {
				pins = append(pins, pin)
			}
		}
		p.buffer = p.buffer[frameSize:]
	}
}

// Reset discards any partial frame after a TCP reassembly gap.
func (p *EventParser) Reset() {
	p.buffer = nil
}

func (p *EventParser) keepMagicPrefix() {
	keep := 0
	limit := len(Magic) - 1
	if len(p.buffer) < limit {
		limit = len(p.buffer)
	}
	for length := limit; length > 0; length-- {
		if bytes.Equal(p.buffer[len(p.buffer)-length:], Magic[:length]) {
			keep = length
			break
		}
	}
	if keep == 0 {
		p.buffer = nil
		return
	}
	p.buffer = append(p.buffer[:0], p.buffer[len(p.buffer)-keep:]...)
}

// ParseAllEvents scans a byte slice for every real-time attendance event and
// returns each user's PIN, in order. A payload may hold several ZK frames (or,
// for a whole capture file, be wrapped in container noise); only frames whose
// command is CmdRegEvent count as events. The PIN is a null-padded ASCII string
// at the start of the frame's data section, so we read its leading digit run.
func ParseAllEvents(payload []byte) []string {
	var pins []string
	off := 0
	for {
		rel := bytes.Index(payload[off:], Magic)
		if rel < 0 {
			return pins
		}
		start := off + rel

		// Need at least magic(4) + size(4) + cmd(2) to classify.
		if start+headerSize+2 > len(payload) {
			return pins
		}

		size := int(binary.LittleEndian.Uint32(payload[start+4 : start+8]))
		cmd := int(binary.LittleEndian.Uint16(payload[start+8 : start+10]))

		if cmd == CmdRegEvent && size >= commandBytes {
			dataStart := start + headerSize + commandBytes
			dataEnd := dataStart + (size - commandBytes)
			if dataEnd > len(payload) {
				dataEnd = len(payload)
			}
			if dataStart < dataEnd {
				if pin := leadingDigits(payload[dataStart:dataEnd]); pin != "" {
					pins = append(pins, pin)
				}
			}
		}

		off = start + len(Magic) // keep scanning for later frames
	}
}

// ParseEvent returns the first complete attendance-event PIN in payload, if
// any. Live capture uses EventParser because a TCP segment may contain only
// part of a frame or several frames.
func ParseEvent(payload []byte) (string, bool) {
	pins := ParseAllEvents(payload)
	if len(pins) == 0 {
		return "", false
	}
	return pins[0], true
}

// leadingDigits returns the run of ASCII digits at the start of b.
func leadingDigits(b []byte) string {
	n := 0
	for n < len(b) && b[n] >= '0' && b[n] <= '9' {
		n++
	}
	return string(b[:n])
}
