package app

import (
	"bytes"
	"database/sql"
	"fmt"
	"strings"
	"sync"
	"time"

	"go.bug.st/serial"
)

// SerialManager owns the connection to the STM32. It auto-discovers which COM
// port the device is on (by probing each one), keeps that connection, and
// re-discovers if the device is unplugged.
type SerialManager struct {
	db *sql.DB

	// Simulate, when set, makes SendAndWaitOK auto-acknowledge without opening
	// any port. Used by replay/offline mode so the ENTER/CLOSE logic can be
	// exercised with no STM32 attached.
	Simulate bool

	mu          sync.Mutex
	port        serial.Port
	portName    string
	connected   bool
	discovering bool
	mode        string
	rediscover  chan struct{}
}

func NewSerialManager(db *sql.DB) *SerialManager {
	return &SerialManager{
		db:         db,
		mode:       "UNKNOWN",
		rediscover: make(chan struct{}, 1),
	}
}

// EnableSimulation disables COM access and sets the mode shown by the local
// dashboard. It is intended for offline UI and replay testing.
func (s *SerialManager) EnableSimulation(initialMode string) {
	initialMode = strings.ToUpper(strings.TrimSpace(initialMode))
	if initialMode != "AUTO" && initialMode != "MANUAL" {
		initialMode = "UNKNOWN"
	}

	s.mu.Lock()
	s.Simulate = true
	s.mode = initialMode
	s.mu.Unlock()
}

// SerialStatus is the small, read-only snapshot shown by the local dashboard.
type SerialStatus struct {
	Connected   bool   `json:"connected"`
	Discovering bool   `json:"discovering"`
	Port        string `json:"port"`
	Mode        string `json:"mode"`
	Simulated   bool   `json:"simulated"`
}

// Status returns a consistent snapshot without exposing the serial port.
func (s *SerialManager) Status() SerialStatus {
	s.mu.Lock()
	defer s.mu.Unlock()

	status := SerialStatus{
		Connected:   s.connected,
		Discovering: s.discovering,
		Port:        s.portName,
		Mode:        s.mode,
		Simulated:   s.Simulate,
	}
	if s.Simulate {
		status.Connected = true
		status.Port = "SIM"
	}
	return status
}

// Start launches the background discovery/keepalive loop. It returns
// immediately; SendAndWaitOK becomes usable once a device is found.
func (s *SerialManager) Start() {
	go s.run()
}

// WaitReady blocks until the STM32 is discovered or the timeout elapses,
// reporting whether it connected. Used before replaying synthetic events into
// the real gate so the first ENTER/CLOSE aren't sent while discovery is still
// walking the COM ports.
func (s *SerialManager) WaitReady(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if s.isConnected() {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return s.isConnected()
}

func (s *SerialManager) run() {
	for {
		if !s.isConnected() {
			s.clearRediscoverRequest()
			if !s.discover() {
				fmt.Println("No STM32 found; retrying...")
				select {
				case <-time.After(SerialRetryInterval):
				case <-s.rediscover:
				}
				continue
			}
		}

		// Wait for either the periodic health check or an immediate rediscovery
		// request from the dashboard.
		timer := time.NewTimer(SerialProbeInterval)
		select {
		case <-timer.C:
			if !s.probeCurrent() {
				s.drop()
			}
		case <-s.rediscover:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			s.drop()
		}
	}
}

// discover walks COM1..COM{MaxCOMPort}, opening each and sending the probe
// command. The first port that answers with the ack token is kept.
func (s *SerialManager) discover() bool {
	s.setDiscovering(true)
	defer s.setDiscovering(false)

	for i := 1; i <= MaxCOMPort; i++ {
		name := fmt.Sprintf("COM%d", i)

		port, err := serial.Open(name, &serial.Mode{BaudRate: SerialBaudRate})
		if err != nil {
			continue // port doesn't exist or is busy
		}
		_ = port.SetReadTimeout(SerialReadTimeout)

		if probe(port) {
			mode := queryMode(port)
			s.mu.Lock()
			s.port = port
			s.portName = name
			s.connected = true
			s.mode = mode
			s.mu.Unlock()
			fmt.Printf("Found device on %s (mode: %s)\n", name, mode)
			return true
		}

		port.Close()
	}
	return false
}

// SendAndWaitOK writes cmd (with the line terminator) and waits for the ack.
// It resends up to SerialCommandAttempts times if no ack arrives, and reports
// success only when the ack token is seen.
func (s *SerialManager) SendAndWaitOK(cmd string) bool {
	if s.Simulate {
		fmt.Printf("[SIM] serial <- %s (auto-OK)\n", cmd)
		return true
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.connected || s.port == nil {
		fmt.Println("Serial not connected; cannot send", cmd)
		return false
	}

	// Discard anything left in the RX buffer from an earlier reply so a stale
	// "OK" (or a partial line) can't be misread as this command's ack. Flushed
	// once here, not between attempts, so a legitimately-late ack still counts.
	_ = s.port.ResetInputBuffer()

	msg := []byte(cmd + SerialLineTerminator)
	for attempt := 1; attempt <= SerialCommandAttempts; attempt++ {
		if _, err := s.port.Write(msg); err != nil {
			fmt.Println("Serial write failed:", err)
			s.dropLocked()
			return false
		}
		if waitAck(s.port, SerialCommandTimeout) {
			return true
		}
		fmt.Printf("No %s ack for %q (attempt %d/%d), resending\n",
			SerialAckToken, cmd, attempt, SerialCommandAttempts)
	}
	return false
}

// SetMode changes the STM32 operating mode and updates the dashboard only
// after the board acknowledges the command.
func (s *SerialManager) SetMode(mode string) bool {
	mode = strings.ToUpper(strings.TrimSpace(mode))
	if mode != "AUTO" && mode != "MANUAL" {
		return false
	}
	if !s.SendAndWaitOK(mode) {
		return false
	}

	s.mu.Lock()
	s.mode = mode
	s.mu.Unlock()
	return true
}

// RequestRediscover drops the current link and wakes the discovery loop. It is
// non-blocking so the dashboard stays responsive while COM ports are scanned.
func (s *SerialManager) RequestRediscover() {
	if s.Simulate {
		return
	}

	s.mu.Lock()
	connected := s.connected
	discovering := s.discovering
	s.mu.Unlock()

	if connected {
		s.drop()
	}
	if discovering {
		return
	}
	select {
	case s.rediscover <- struct{}{}:
	default:
	}
}

func (s *SerialManager) clearRediscoverRequest() {
	select {
	case <-s.rediscover:
	default:
	}
}

func (s *SerialManager) isConnected() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.connected
}

func (s *SerialManager) setDiscovering(discovering bool) {
	s.mu.Lock()
	s.discovering = discovering
	s.mu.Unlock()
}

func (s *SerialManager) probeCurrent() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.port == nil {
		return false
	}
	return probe(s.port)
}

func (s *SerialManager) drop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropLocked()
}

func (s *SerialManager) dropLocked() {
	if s.connected {
		fmt.Println("Serial device on", s.portName, "disconnected")
	}
	if s.port != nil {
		s.port.Close()
		s.port = nil
	}
	s.connected = false
	s.portName = ""
	s.mode = "UNKNOWN"
}

// probe sends the "are you available" command and reports whether the device
// acked.
func probe(port serial.Port) bool {
	// Clear stale RX bytes first so a leftover reply isn't taken as the ack.
	_ = port.ResetInputBuffer()
	if _, err := port.Write([]byte(SerialProbeCommand)); err != nil {
		return false
	}
	return waitAck(port, SerialCommandTimeout)
}

// queryMode asks the board for its boot/current mode. Failure to answer does
// not reject an otherwise valid serial device; the dashboard shows UNKNOWN.
func queryMode(port serial.Port) string {
	_ = port.ResetInputBuffer()
	if _, err := port.Write([]byte("MODE?" + SerialLineTerminator)); err != nil {
		return "UNKNOWN"
	}
	if response, ok := waitForAny(port, SerialCommandTimeout, "AUTO", "MANUAL"); ok {
		return response
	}
	return "UNKNOWN"
}

// waitAck reads from the port until the ack token appears (case-insensitive)
// or the timeout elapses.
func waitAck(port serial.Port, timeout time.Duration) bool {
	_, ok := waitForAny(port, timeout, SerialAckToken)
	return ok
}

func waitForAny(port serial.Port, timeout time.Duration, tokens ...string) (string, bool) {
	deadline := time.Now().Add(timeout)
	upperTokens := make([]string, len(tokens))
	for i, token := range tokens {
		upperTokens[i] = strings.ToUpper(token)
	}

	var buf bytes.Buffer
	chunk := make([]byte, 64)

	for time.Now().Before(deadline) {
		n, err := port.Read(chunk)
		if n > 0 {
			buf.Write(chunk[:n])
			response := strings.ToUpper(buf.String())
			for i, token := range upperTokens {
				if strings.Contains(response, token) {
					return strings.ToUpper(tokens[i]), true
				}
			}
		}
		if err != nil {
			return "", false // real read error (e.g. device unplugged)
		}
		// n == 0 with no error means the read timed out this cycle; loop
		// until the overall deadline.
	}
	return "", false
}
