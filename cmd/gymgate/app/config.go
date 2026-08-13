package app

import "time"

// ZK device
const (
	DeviceIP   = "192.168.1.201"
	DevicePort = 4370
)

// Leave empty to automatically find the network interface
// that appears to be on the same subnet as DeviceIP.
const CaptureDevice = ""

// Ignore repeat events for the same PIN within this window. Guards against TCP
// retransmissions and the same packet being observed more than once. The ZK
// wire framing itself is decoded in the dependency-free zk package.
const EventDebounce = 3 * time.Second

// Serial
const (
	SerialBaudRate    = 115200
	SerialReadTimeout = 300 * time.Millisecond
	// go.bug.st/serial exposes no write-timeout knob, so writes are blocking;
	// that's fine for the tiny ENTER/CLOSE/PING messages sent at 115200.

	SerialProbeCommand = "PING\n"

	// Idle health check: how often to PING the connected STM32. If it doesn't
	// ack, the link is dropped and the COM1..COM{MaxCOMPort} discovery scan
	// restarts on the next loop.
	SerialProbeInterval = 10 * time.Minute
	// Backoff between discovery scans while no device is connected.
	SerialRetryInterval = 500 * time.Millisecond

	SerialCommandTimeout = 500 * time.Millisecond

	// A reply is accepted as success if it contains this token
	// (matched case-insensitively, so "OK", "ok", "OK\r\n" all pass).
	SerialAckToken = "OK"

	// Appended to ENTER/CLOSE/PING before sending.
	SerialLineTerminator = "\n"

	// How many times to (re)send a gate command while waiting for the ack
	// before giving up on that event.
	SerialCommandAttempts = 5

	// How long replay-with-real-serial waits for the STM32 to be discovered
	// before it starts firing events (so the first ones aren't dropped).
	SerialWaitTimeout = 10 * time.Second
)

// COM ports to check.
// COM1 through COM32 is plenty for this machine.
const MaxCOMPort = 10

// Local dashboard. It binds only to loopback so it is not exposed to the gym
// LAN; open DashboardURL from a browser on the GymGate PC.
const (
	DashboardAddress = "127.0.0.1:8787"
	DashboardURL     = "http://127.0.0.1:8787/"
)

// Database
const DatabaseFile = "gym.db"
