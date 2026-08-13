module gymgate

// Pinned to 1.20: it is the last Go release whose binaries run on Windows 7.
// Go 1.21+ requires Windows 10. Do not bump this without dropping Win7 support.
go 1.20

require (
	github.com/google/gopacket v1.1.19
	github.com/mattn/go-sqlite3 v1.14.22
	go.bug.st/serial v1.6.2
)

require (
	github.com/creack/goselect v0.1.2 // indirect
	golang.org/x/sys v0.0.0-20220829200755-d48e67d00261 // indirect
)
