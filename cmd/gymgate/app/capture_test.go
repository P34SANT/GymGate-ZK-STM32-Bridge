package app

import (
	"encoding/hex"
	"net"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/tcpassembly"
)

// TestSameSubnet covers the interface auto-selection logic used to find the NIC
// that can see the ZK device's traffic.
func TestSameSubnet(t *testing.T) {
	mask24 := net.CIDRMask(24, 32)
	mask16 := net.CIDRMask(16, 32)
	device := net.ParseIP("192.168.1.201")

	cases := []struct {
		name  string
		iface string
		mask  net.IPMask
		want  bool
	}{
		{"same /24", "192.168.1.10", mask24, true},
		{"different third octet /24", "192.168.2.10", mask24, false},
		{"same /16 across third octet", "192.168.2.10", mask16, true},
		{"unrelated network", "10.0.0.5", mask24, false},
	}

	for _, c := range cases {
		got := sameSubnet(net.ParseIP(c.iface), device, c.mask)
		if got != c.want {
			t.Errorf("%s: sameSubnet(%s, 192.168.1.201, %v) = %v, want %v",
				c.name, c.iface, c.mask, got, c.want)
		}
	}
}

func TestCaptureEstablishedTCPStreamWithoutSYN(t *testing.T) {
	frame, err := hex.DecodeString("5050827d2c000000f401496e01000000" +
		"32343431310000000000000000000000" +
		"000000000000000001001a080c13030f" +
		"00000000")
	if err != nil {
		t.Fatal(err)
	}

	var events []AttendanceEvent
	factory := &attendanceStreamFactory{
		handler:  func(event AttendanceEvent) { events = append(events, event) },
		lastSeen: make(map[string]time.Time),
	}
	assembler := tcpassembly.NewAssembler(tcpassembly.NewStreamPool(factory))

	seen := time.Unix(100, 0)
	ipFlow := gopacket.NewFlow(layers.EndpointIPv4,
		net.ParseIP(DeviceIP).To4(), net.ParseIP("192.168.1.10").To4())
	tcp := &layers.TCP{
		SrcPort: layers.TCPPort(DevicePort),
		DstPort: 50000,
		Seq:     9000,
		ACK:     true,
	}
	tcp.Payload = frame

	assembler.AssembleWithTimestamp(ipFlow, tcp, seen)
	if len(events) != 0 {
		t.Fatalf("event arrived before midstream flush: %v", events)
	}
	assembler.FlushWithOptions(tcpassembly.FlushOptions{T: seen.Add(time.Nanosecond)})

	if len(events) != 1 || events[0].ID != "24411" {
		t.Fatalf("got events %v, want one event for 24411", events)
	}
}

func TestCaptureEstablishedStreamAfterACKOnlyPacket(t *testing.T) {
	frame, err := hex.DecodeString("5050827d2c000000f401496e01000000" +
		"32343431310000000000000000000000" +
		"000000000000000001001a080c13030f" +
		"00000000")
	if err != nil {
		t.Fatal(err)
	}

	var events []AttendanceEvent
	factory := &attendanceStreamFactory{
		handler:  func(event AttendanceEvent) { events = append(events, event) },
		lastSeen: make(map[string]time.Time),
	}
	assembler := tcpassembly.NewAssembler(tcpassembly.NewStreamPool(factory))
	seen := time.Unix(100, 0)
	ipFlow := gopacket.NewFlow(layers.EndpointIPv4,
		net.ParseIP(DeviceIP).To4(), net.ParseIP("192.168.1.10").To4())

	ack := &layers.TCP{SrcPort: layers.TCPPort(DevicePort), DstPort: 50000, Seq: 9000, ACK: true}
	assembler.AssembleWithTimestamp(ipFlow, ack, seen)

	data := &layers.TCP{SrcPort: layers.TCPPort(DevicePort), DstPort: 50000, Seq: 9000, ACK: true}
	data.Payload = frame
	assembler.AssembleWithTimestamp(ipFlow, data, seen.Add(time.Millisecond))
	assembler.FlushWithOptions(tcpassembly.FlushOptions{T: seen.Add(time.Millisecond + time.Nanosecond)})

	if len(events) != 1 || events[0].ID != "24411" {
		t.Fatalf("got events %v, want one event for 24411", events)
	}
}

func TestCompletePacketEventsRequiresFullFrame(t *testing.T) {
	frame, err := hex.DecodeString("5050827d2c000000f401496e01000000" +
		"32343431310000000000000000000000" +
		"000000000000000001001a080c13030f" +
		"00000000")
	if err != nil {
		t.Fatal(err)
	}
	if pins := completePacketEvents(frame[:24]); len(pins) != 0 {
		t.Fatalf("partial frame produced events %v", pins)
	}
	if pins := completePacketEvents(frame); len(pins) != 1 || pins[0] != "24411" {
		t.Fatalf("complete frame produced %v, want [24411]", pins)
	}
}

func TestChooseCaptureDevicePrefersWindowsRoute(t *testing.T) {
	mask := net.CIDRMask(24, 32)
	devs := []pcap.Interface{
		{Name: "virtual", Description: "VirtualBox Adapter", Addresses: []pcap.InterfaceAddress{{IP: net.ParseIP("192.168.1.20"), Netmask: mask}}},
		{Name: "ethernet", Description: "Realtek PCIe", Addresses: []pcap.InterfaceAddress{{IP: net.ParseIP("192.168.1.10"), Netmask: mask}}},
	}
	selected, candidates := chooseCaptureDevice(devs, net.ParseIP(DeviceIP), net.ParseIP("192.168.1.10"))
	if selected != "ethernet" || len(candidates) != 2 {
		t.Fatalf("selected %q with %d candidates, want ethernet with 2", selected, len(candidates))
	}
}

func TestChooseCaptureDeviceAvoidsVirtualAdapter(t *testing.T) {
	mask := net.CIDRMask(24, 32)
	devs := []pcap.Interface{
		{Name: "virtual", Description: "VMware Network Adapter", Addresses: []pcap.InterfaceAddress{{IP: net.ParseIP("192.168.1.20"), Netmask: mask}}},
		{Name: "ethernet", Description: "Intel Ethernet", Addresses: []pcap.InterfaceAddress{{IP: net.ParseIP("192.168.1.10"), Netmask: mask}}},
	}
	selected, _ := chooseCaptureDevice(devs, net.ParseIP(DeviceIP), nil)
	if selected != "ethernet" {
		t.Fatalf("selected %q, want ethernet", selected)
	}
}
