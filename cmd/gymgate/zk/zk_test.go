package zk

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

// mustHex decodes a hex string into bytes, failing the test on bad input.
func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex: %v", err)
	}
	return b
}

// Exact bytes lifted from the SmartSniff captures.
const (
	// entering ok.ssp @2316: CMD_REG_EVENT (500), PIN 24411.
	frameRegEvent24411 = "5050827d2c000000f401496e01000000" +
		"32343431310000000000000000000000" +
		"000000000000000001001a080c13030f" +
		"00000000"

	// entering ok.ssp @2588: CMD_PREPARE_DATA (150). Also carries "24411" but
	// is the vendor software downloading the attlog — must NOT be an event.
	framePrepareData150 = "5050827d2400000096002b742cb67a00" +
		"32343431310000000000000000000000" +
		"0000000000000000006f0000"

	// entering ok.ssp @2434: CMD_ACK_OK (2000). No PIN, no event.
	frameAckOK2000 = "5050827d08000000d00703422cb60000"
)

func TestParseEvent_RegEventYieldsPIN(t *testing.T) {
	pin, ok := ParseEvent(mustHex(t, frameRegEvent24411))
	if !ok || pin != "24411" {
		t.Fatalf("got (%q, %v), want (\"24411\", true)", pin, ok)
	}
}

// TestParseAllEvents_SingleFrame confirms the multi-event scanner used by the
// offline replay path returns exactly the one event in a single-event frame.
func TestParseAllEvents_SingleFrame(t *testing.T) {
	pins := ParseAllEvents(mustHex(t, frameRegEvent24411))
	if len(pins) != 1 || pins[0] != "24411" {
		t.Fatalf("got %v, want [24411]", pins)
	}
}

func TestParseEvent_IgnoresNonEventCommands(t *testing.T) {
	cases := map[string]string{
		"CMD_PREPARE_DATA": framePrepareData150,
		"CMD_ACK_OK":       frameAckOK2000,
	}
	for name, frame := range cases {
		if pin, ok := ParseEvent(mustHex(t, frame)); ok {
			t.Errorf("%s: expected no event, got pin %q", name, pin)
		}
	}
}

func TestParseEvent_JunkYieldsNothing(t *testing.T) {
	if pin, ok := ParseEvent([]byte("no zk frames here")); ok {
		t.Errorf("expected no event from junk, got pin %q", pin)
	}
}

func TestEventParser_FrameSplitAcrossFeeds(t *testing.T) {
	frame := mustHex(t, frameRegEvent24411)
	var parser EventParser
	if pins := parser.Feed(frame[:13]); len(pins) != 0 {
		t.Fatalf("first feed got %v, want no complete event", pins)
	}
	pins := parser.Feed(frame[13:])
	if len(pins) != 1 || pins[0] != "24411" {
		t.Fatalf("second feed got %v, want [24411]", pins)
	}
}

func TestEventParser_MultipleFramesInOneFeed(t *testing.T) {
	frame := mustHex(t, frameRegEvent24411)
	payload := append(append([]byte{}, frame...), frame...)
	var parser EventParser
	pins := parser.Feed(payload)
	if len(pins) != 2 || pins[0] != "24411" || pins[1] != "24411" {
		t.Fatalf("got %v, want [24411 24411]", pins)
	}
}

func TestEventParser_PreservesIncompleteMagicAndHeader(t *testing.T) {
	frame := mustHex(t, frameRegEvent24411)
	var parser EventParser
	if pins := parser.Feed(append([]byte("noise"), frame[:3]...)); len(pins) != 0 {
		t.Fatalf("partial magic got %v", pins)
	}
	if pins := parser.Feed(frame[3:7]); len(pins) != 0 {
		t.Fatalf("partial header got %v", pins)
	}
	pins := parser.Feed(frame[7:])
	if len(pins) != 1 || pins[0] != "24411" {
		t.Fatalf("completed frame got %v, want [24411]", pins)
	}
}

func TestEventParser_RecoversAfterOversizedFrame(t *testing.T) {
	bad := append(append([]byte{}, Magic...), 0xff, 0xff, 0xff, 0x7f)
	frame := mustHex(t, frameRegEvent24411)
	var parser EventParser
	pins := parser.Feed(append(bad, frame...))
	if len(pins) != 1 || pins[0] != "24411" {
		t.Fatalf("got %v, want [24411]", pins)
	}
}

func TestEventParser_ResetDropsPartialFrame(t *testing.T) {
	frame := mustHex(t, frameRegEvent24411)
	var parser EventParser
	parser.Feed(frame[:20])
	parser.Reset()
	if pins := parser.Feed(frame[20:]); len(pins) != 0 {
		t.Fatalf("got %v after reset, want no event", pins)
	}
}

// TestParseEvent_RealCaptures scans each raw .ssp file. Because ParseEvent keys
// strictly on CMD_REG_EVENT, feeding a whole capture (ping noise, ACKs, and
// attlog-download frames included) must still return exactly the one real
// attendance PIN. Skips if the captures aren't present.
func TestParseEvent_RealCaptures(t *testing.T) {
	root := filepath.Join("..", "..", "..") // repo root, relative to this package
	cases := map[string]string{
		"entering ok.ssp":   "24411",
		"entering ok 2.ssp": "10099",
		"exiting ok.ssp":    "24411",
	}
	for file, want := range cases {
		data, err := os.ReadFile(filepath.Join(root, file))
		if err != nil {
			t.Skipf("capture %q not available: %v", file, err)
		}
		pin, ok := ParseEvent(data)
		if !ok || pin != want {
			t.Errorf("%s: got (%q, %v), want (%q, true)", file, pin, ok, want)
		}
	}
}
