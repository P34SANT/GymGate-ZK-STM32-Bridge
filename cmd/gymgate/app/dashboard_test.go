package app

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.bug.st/serial"
)

func TestDashboardPageIsPersianRTL(t *testing.T) {
	dashboard := &dashboardServer{}
	request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/", nil)
	recorder := httptest.NewRecorder()

	dashboard.page(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", recorder.Code)
	}
	body := recorder.Body.String()
	for _, want := range []string{`lang="fa"`, `dir="rtl"`, "کنترل گیت باشگاه"} {
		if !strings.Contains(body, want) {
			t.Errorf("dashboard HTML missing %q", want)
		}
	}
}

func TestDashboardManualActionUpdatesMode(t *testing.T) {
	port := &fakeSerialPort{reads: [][]byte{[]byte("OK\r\n")}}
	manager := NewSerialManager(nil)
	manager.port = port
	manager.portName = "COM4"
	manager.connected = true
	dashboard := &dashboardServer{serial: manager}

	request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/action", strings.NewReader(`{"action":"MANUAL"}`))
	request.Header.Set("X-GymGate-UI", "1")
	request.Header.Set("Origin", "http://127.0.0.1")
	recorder := httptest.NewRecorder()

	dashboard.action(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
	if got := manager.Status().Mode; got != "MANUAL" {
		t.Fatalf("mode = %q, want MANUAL", got)
	}
	if got := string(port.writes.Bytes()); got != "MANUAL\n" {
		t.Fatalf("serial write = %q, want %q", got, "MANUAL\n")
	}
}

func TestDashboardRejectsCrossOriginAction(t *testing.T) {
	dashboard := &dashboardServer{serial: NewSerialManager(nil)}
	request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/action", strings.NewReader(`{"action":"ENTER"}`))
	request.Header.Set("X-GymGate-UI", "1")
	request.Header.Set("Origin", "http://example.com")
	recorder := httptest.NewRecorder()

	dashboard.action(recorder, request)

	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", recorder.Code)
	}
}

func TestDashboardSummary(t *testing.T) {
	db, err := OpenDatabase(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if _, err := db.Exec(`
		INSERT INTO users (id, inside, last_event) VALUES
		('1001', 1, '2026-08-13 10:00:00'),
		('1002', 0, '2026-08-13 11:00:00')
	`); err != nil {
		t.Fatal(err)
	}

	inside, recent, err := DashboardSummary(db)
	if err != nil {
		t.Fatal(err)
	}
	if inside != 1 {
		t.Fatalf("inside = %d, want 1", inside)
	}
	if len(recent) != 2 || recent[0].ID != "1002" {
		t.Fatalf("recent = %#v, want newest user 1002 first", recent)
	}
}

type fakeSerialPort struct {
	reads  [][]byte
	writes bytes.Buffer
}

func (p *fakeSerialPort) SetMode(*serial.Mode) error { return nil }
func (p *fakeSerialPort) Drain() error               { return nil }
func (p *fakeSerialPort) ResetInputBuffer() error    { return nil }
func (p *fakeSerialPort) ResetOutputBuffer() error   { return nil }
func (p *fakeSerialPort) SetDTR(bool) error          { return nil }
func (p *fakeSerialPort) SetRTS(bool) error          { return nil }
func (p *fakeSerialPort) GetModemStatusBits() (*serial.ModemStatusBits, error) {
	return &serial.ModemStatusBits{}, nil
}
func (p *fakeSerialPort) SetReadTimeout(time.Duration) error { return nil }
func (p *fakeSerialPort) Close() error                       { return nil }
func (p *fakeSerialPort) Break(time.Duration) error          { return nil }

func (p *fakeSerialPort) Read(buffer []byte) (int, error) {
	if len(p.reads) == 0 {
		return 0, nil
	}
	read := p.reads[0]
	p.reads = p.reads[1:]
	return copy(buffer, read), nil
}

func (p *fakeSerialPort) Write(data []byte) (int, error) {
	return p.writes.Write(data)
}

var _ io.ReadWriteCloser = (*fakeSerialPort)(nil)
var _ serial.Port = (*fakeSerialPort)(nil)
