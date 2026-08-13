package app

import (
	"fmt"
	"os"
	"time"

	"gymgate/cmd/gymgate/zk"
)

// ReplayFile reads a SmartSniff .ssp capture, extracts every real-time
// attendance event in it, and feeds each one through handler as if it had just
// been sniffed live. This exercises the whole parse -> state -> serial pipeline
// offline, with no ZK device or network — useful for testing on a dev box.
func ReplayFile(path string, handler func(AttendanceEvent)) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read capture %q: %w", path, err)
	}

	pins := zk.ParseAllEvents(data)
	if len(pins) == 0 {
		fmt.Println("No attendance events (CMD_REG_EVENT) found in", path)
		return nil
	}

	fmt.Printf("Replaying %d event(s) from %s\n", len(pins), path)
	for _, pin := range pins {
		handler(AttendanceEvent{ID: pin, Time: time.Now()})
		time.Sleep(500 * time.Millisecond) // pace so the output is readable
	}
	return nil
}
