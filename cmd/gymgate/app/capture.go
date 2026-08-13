package app

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/tcpassembly"

	"gymgate/cmd/gymgate/zk"
)

// AttendanceEvent is a single successful attendance read for a user.
type AttendanceEvent struct {
	ID   string
	Time time.Time
}

// StartCapture opens the capture interface, filters for ZK device traffic, and
// invokes handler once per (debounced) real-time attendance event. It blocks
// forever on the packet loop; it only returns if capture setup fails.
func StartCapture(handler func(AttendanceEvent)) error {
	dev, err := selectDevice()
	if err != nil {
		return err
	}
	fmt.Println("Capture interface:", dev)

	handle, promiscuous, err := openCapture(dev)
	if err != nil {
		return fmt.Errorf("open %s: %w", dev, err)
	}
	defer handle.Close()
	if promiscuous {
		fmt.Println("Capture mode: promiscuous")
	} else {
		fmt.Println("Capture mode: normal (promiscuous mode unavailable)")
	}

	filter := installCaptureFilter(handle)
	if filter == "" {
		fmt.Println("Capture filter: none (software filtering enabled)")
	} else {
		fmt.Println("Capture filter:", filter)
	}
	fmt.Println("Capture link type:", handle.LinkType())
	fmt.Println("Listening for attendance events...")

	factory := &attendanceStreamFactory{
		handler:  handler,
		lastSeen: make(map[string]time.Time),
	}
	pool := tcpassembly.NewStreamPool(factory)
	assembler := tcpassembly.NewAssembler(pool)
	defer assembler.FlushAll()
	knownFlows := make(map[string]time.Time)
	trafficLogged := false
	decodeErrors := 0
	lastMaintenance := time.Now()
	started := time.Now()
	warnedNoTraffic := false

	source := gopacket.NewPacketSource(handle, handle.LinkType())
	for {
		packet, err := source.NextPacket()
		if err == pcap.NextErrorTimeoutExpired {
			maintainAssembler(assembler, knownFlows, time.Now())
			if !trafficLogged && !warnedNoTraffic && time.Since(started) >= 30*time.Second {
				fmt.Println("Capture warning: no ZK TCP payload seen yet; verify the selected adapter and WinPcap permissions")
				warnedNoTraffic = true
			}
			continue
		}
		if err != nil {
			return fmt.Errorf("read packets from %s: %w", dev, err)
		}
		if packet.ErrorLayer() != nil {
			decodeErrors++
			if decodeErrors <= 3 {
				fmt.Println("Capture decode warning:", packet.ErrorLayer().Error())
			}
		}

		// The real-time event is pushed FROM the device.
		ip, ok := packet.NetworkLayer().(*layers.IPv4)
		if !ok || ip.SrcIP.String() != DeviceIP {
			continue
		}
		tcp, ok := packet.TransportLayer().(*layers.TCP)
		if !ok || int(tcp.SrcPort) != DevicePort {
			continue
		}
		if !tcp.SYN && !tcp.FIN && !tcp.RST && len(tcp.Payload) == 0 {
			continue
		}
		if len(tcp.Payload) > 0 && !trafficLogged {
			fmt.Println("Capture traffic detected from ZK device; decoding TCP stream...")
			trafficLogged = true
		}

		seen := packet.Metadata().Timestamp
		if seen.IsZero() {
			seen = time.Now()
		}

		// Most ZK events fit in one packet. Decode only complete frames immediately
		// as a compatibility fast path; tcpassembly below still handles fragmented
		// and out-of-order delivery. The shared debounce suppresses duplicates.
		for _, pin := range completePacketEvents(tcp.Payload) {
			factory.handlePIN(pin, seen)
		}

		flowKey := ip.NetworkFlow().String() + "|" + tcp.TransportFlow().String()
		_, knownFlow := knownFlows[flowKey]
		knownFlows[flowKey] = seen
		assembler.AssembleWithTimestamp(ip.NetworkFlow(), tcp, seen)

		// GymGate usually starts while the vendor software's TCP connection is
		// already established, so the first packet we see has no SYN. tcpassembly
		// buffers such a packet waiting for an earlier sequence number unless it is
		// flushed. Flush only the first midstream packet; later packets retain normal
		// ordering and gap handling.
		if !knownFlow && !tcp.SYN {
			assembler.FlushWithOptions(tcpassembly.FlushOptions{T: seen.Add(time.Nanosecond)})
		}
		if tcp.FIN || tcp.RST {
			delete(knownFlows, flowKey)
		}
		if time.Since(lastMaintenance) >= 5*time.Second {
			maintainAssembler(assembler, knownFlows, time.Now())
			lastMaintenance = time.Now()
		}
	}
}

func completePacketEvents(payload []byte) []string {
	var parser zk.EventParser
	return parser.Feed(payload)
}

func openCapture(device string) (*pcap.Handle, bool, error) {
	handle, err := pcap.OpenLive(device, 65536, true, time.Second)
	if err == nil {
		return handle, true, nil
	}

	promiscuousError := err
	handle, err = pcap.OpenLive(device, 65536, false, time.Second)
	if err == nil {
		fmt.Println("Capture warning: promiscuous open failed:", promiscuousError)
		return handle, false, nil
	}
	return nil, false, fmt.Errorf("promiscuous: %v; normal: %w", promiscuousError, err)
}

func installCaptureFilter(handle *pcap.Handle) string {
	filters := []string{
		fmt.Sprintf("tcp and src host %s and src port %d", DeviceIP, DevicePort),
		fmt.Sprintf("tcp and host %s and port %d", DeviceIP, DevicePort),
		fmt.Sprintf("tcp port %d", DevicePort),
	}
	for _, filter := range filters {
		if err := handle.SetBPFFilter(filter); err == nil {
			return filter
		} else {
			fmt.Printf("Capture warning: filter %q failed: %v\n", filter, err)
		}
	}
	return ""
}

func maintainAssembler(
	assembler *tcpassembly.Assembler,
	knownFlows map[string]time.Time,
	now time.Time,
) {
	cutoff := now.Add(-5 * time.Second)
	assembler.FlushOlderThan(cutoff)
	for flow, lastSeen := range knownFlows {
		if lastSeen.Before(cutoff) {
			delete(knownFlows, flow)
		}
	}
}

type attendanceStreamFactory struct {
	handler  func(AttendanceEvent)
	lastSeen map[string]time.Time
}

func (f *attendanceStreamFactory) New(_, _ gopacket.Flow) tcpassembly.Stream {
	return &attendanceStream{factory: f}
}

type attendanceStream struct {
	factory *attendanceStreamFactory
	parser  zk.EventParser
}

func (s *attendanceStream) Reassembled(chunks []tcpassembly.Reassembly) {
	for _, chunk := range chunks {
		if chunk.Skip != 0 {
			s.parser.Reset()
		}
		for _, pin := range s.parser.Feed(chunk.Bytes) {
			s.factory.handlePIN(pin, chunk.Seen)
		}
	}
}

func (s *attendanceStream) ReassemblyComplete() {
	s.parser.Reset()
}

func (f *attendanceStreamFactory) handlePIN(pin string, seen time.Time) {
	if seen.IsZero() {
		seen = time.Now()
	}
	if previous, ok := f.lastSeen[pin]; ok {
		elapsed := seen.Sub(previous)
		if elapsed >= 0 && elapsed < EventDebounce {
			return
		}
	}
	f.lastSeen[pin] = seen
	f.handler(AttendanceEvent{ID: pin, Time: seen})
}

// selectDevice returns the pcap device name to sniff on. If CaptureDevice is
// set it is used verbatim; otherwise we pick the interface whose IPv4 address
// shares a subnet with DeviceIP.
func selectDevice() (string, error) {
	if CaptureDevice != "" {
		return CaptureDevice, nil
	}

	target := net.ParseIP(DeviceIP)
	if target == nil {
		return "", fmt.Errorf("invalid DeviceIP %q", DeviceIP)
	}

	devs, err := pcap.FindAllDevs()
	if err != nil {
		return "", fmt.Errorf("list interfaces: %w", err)
	}

	preferred := routeLocalIP(target)
	if selected, candidates := chooseCaptureDevice(devs, target, preferred); selected != "" {
		if len(candidates) > 1 {
			fmt.Println("Capture candidates:")
			for _, candidate := range candidates {
				fmt.Printf("  %s  %s  %s\n", candidate.ip, candidate.name, candidate.description)
			}
		}
		if preferred != nil {
			fmt.Println("Windows route uses local IP:", preferred)
		}
		return selected, nil
	}

	var available []string
	for _, d := range devs {
		var ips []string
		for _, address := range d.Addresses {
			if address.IP != nil {
				ips = append(ips, address.IP.String())
			}
		}
		available = append(available, fmt.Sprintf("  %-48s %v %s", d.Name, ips, d.Description))
	}

	return "", fmt.Errorf(
		"no interface shares a subnet with %s.\nAvailable interfaces:\n%s\n"+
			"Set CaptureDevice in config.go to one of the names above, or run on the gym PC.",
		DeviceIP, strings.Join(available, "\n"))
}

type captureCandidate struct {
	name        string
	description string
	ip          string
	prefix      int
	preferred   bool
	virtual     bool
}

func chooseCaptureDevice(devs []pcap.Interface, target, preferred net.IP) (string, []captureCandidate) {
	var candidates []captureCandidate
	for _, device := range devs {
		for _, address := range device.Addresses {
			if !sameSubnet(address.IP, target, address.Netmask) {
				continue
			}
			prefix, _ := address.Netmask.Size()
			candidates = append(candidates, captureCandidate{
				name:        device.Name,
				description: device.Description,
				ip:          address.IP.String(),
				prefix:      prefix,
				preferred:   preferred != nil && address.IP.Equal(preferred),
				virtual:     looksVirtual(device.Name + " " + device.Description),
			})
		}
	}

	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].preferred != candidates[j].preferred {
			return candidates[i].preferred
		}
		if candidates[i].virtual != candidates[j].virtual {
			return !candidates[i].virtual
		}
		return candidates[i].prefix > candidates[j].prefix
	})
	if len(candidates) == 0 {
		return "", nil
	}
	return candidates[0].name, candidates
}

func routeLocalIP(target net.IP) net.IP {
	connection, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: target, Port: DevicePort})
	if err != nil {
		return nil
	}
	defer connection.Close()
	address, ok := connection.LocalAddr().(*net.UDPAddr)
	if !ok {
		return nil
	}
	return address.IP
}

func looksVirtual(value string) bool {
	value = strings.ToLower(value)
	for _, marker := range []string{"virtual", "vmware", "virtualbox", "loopback", "tunnel", "vpn"} {
		if strings.Contains(value, marker) {
			return true
		}
	}
	return false
}

func sameSubnet(ifaceIP, deviceIP net.IP, mask net.IPMask) bool {
	a4 := ifaceIP.To4()
	d4 := deviceIP.To4()
	if a4 == nil || d4 == nil || mask == nil {
		return false
	}
	return a4.Mask(mask).Equal(d4.Mask(mask))
}
