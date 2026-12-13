package server

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const arpTimeout = 2 * time.Second

var broadcastMAC = net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

type UnmanagedHost struct {
	Address  string
	Hostname string
	MAC      string
}

// ScanForUnmanagedHosts ARP-sweeps the server's local subnet (like `nmap -sn`
// does on a local network) and reports addresses that answer but have no row
// in the devices table (no client installed). Requires CAP_NET_RAW (root).
func (s *Server) ScanForUnmanagedHosts() ([]UnmanagedHost, error) {
	iface, subnet, err := localInterface()
	if err != nil {
		return nil, err
	}

	known, err := s.knownAddresses()
	if err != nil {
		return nil, err
	}

	var candidates []net.IP
	for _, addr := range hostAddresses(subnet) {
		if known[addr] {
			continue
		}
		candidates = append(candidates, net.ParseIP(addr).To4())
	}

	replies, err := arpSweep(iface, subnet.IP, candidates, arpTimeout)
	if err != nil {
		return nil, err
	}

	var results []UnmanagedHost
	for _, ip := range candidates {
		addr := ip.String()
		mac, ok := replies[addr]
		if !ok {
			continue
		}
		host := UnmanagedHost{Address: addr, MAC: mac.String()}
		if names, err := net.LookupAddr(addr); err == nil && len(names) > 0 {
			host.Hostname = strings.TrimSuffix(names[0], ".")
		}
		results = append(results, host)
	}

	return results, nil
}

func (s *Server) knownAddresses() (map[string]bool, error) {
	rows, err := s.db.Query(`SELECT address FROM devices`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	known := make(map[string]bool)
	for rows.Next() {
		var address string
		if err := rows.Scan(&address); err != nil {
			return nil, err
		}
		known[address] = true
	}
	return known, rows.Err()
}

// localInterface finds the server's primary non-loopback IPv4 interface,
// along with its address/subnet mask
func localInterface() (*net.Interface, *net.IPNet, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, nil, err
	}
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipnet, ok := addr.(*net.IPNet)
			if !ok || ipnet.IP.IsLoopback() {
				continue
			}
			if ip4 := ipnet.IP.To4(); ip4 != nil {
				return &iface, &net.IPNet{IP: ip4, Mask: ipnet.Mask}, nil
			}
		}
	}
	return nil, nil, fmt.Errorf("no non-loopback IPv4 interface found")
}

// hostAddresses enumerates every usable host IP in a subnet (skips network/broadcast addresses)
func hostAddresses(subnet *net.IPNet) []string {
	base := binary.BigEndian.Uint32(subnet.IP.To4())
	mask := binary.BigEndian.Uint32(net.IP(subnet.Mask).To4())
	network := base & mask
	broadcast := network | ^mask

	var addrs []string
	for ip := network + 1; ip < broadcast; ip++ {
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, ip)
		addrs = append(addrs, net.IP(b).String())
	}
	return addrs
}

func htons(v uint16) uint16 {
	return v<<8&0xff00 | v>>8&0x00ff
}

// arpSweep sends an ARP request for every target over a raw AF_PACKET
// socket and collects replies for the given timeout window. Reading the
// OS's own ARP cache would be simpler, but a raw request/reply exchange
// (like nmap's -sn) also catches hosts that silently drop ICMP.
func arpSweep(iface *net.Interface, srcIP net.IP, targets []net.IP, timeout time.Duration) (map[string]net.HardwareAddr, error) {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(unix.ETH_P_ARP)))
	if err != nil {
		return nil, fmt.Errorf("arp socket: %w", err)
	}
	defer unix.Close(fd)

	bindAddr := unix.SockaddrLinklayer{
		Protocol: htons(unix.ETH_P_ARP),
		Ifindex:  iface.Index,
	}
	if err := unix.Bind(fd, &bindAddr); err != nil {
		return nil, fmt.Errorf("arp bind: %w", err)
	}

	srcMAC := iface.HardwareAddr
	srcIP4 := srcIP.To4()

	dstAddr := unix.SockaddrLinklayer{
		Ifindex: iface.Index,
		Halen:   6,
	}
	copy(dstAddr.Addr[:6], broadcastMAC)

	for _, ip := range targets {
		frame := buildARPRequest(srcMAC, srcIP4, ip.To4())
		if err := unix.Sendto(fd, frame, 0, &dstAddr); err != nil {
			slog.Warn("arp send", "ip", ip, "err", err)
		}
	}

	replies := make(map[string]net.HardwareAddr)
	deadline := time.Now().Add(timeout)
	buf := make([]byte, 128)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		tv := unix.NsecToTimeval(remaining.Nanoseconds())
		if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
			return nil, fmt.Errorf("arp set timeout: %w", err)
		}

		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
				break
			}
			return nil, fmt.Errorf("arp recv: %w", err)
		}
		if n < 42 {
			continue
		}
		if binary.BigEndian.Uint16(buf[12:14]) != unix.ETH_P_ARP {
			continue
		}
		const arpReply = 2
		if binary.BigEndian.Uint16(buf[20:22]) != arpReply {
			continue
		}

		senderMAC := make(net.HardwareAddr, 6)
		copy(senderMAC, buf[22:28])
		senderIP := net.IP(buf[28:32]).String()
		replies[senderIP] = senderMAC
	}

	return replies, nil
}

// buildARPRequest constructs a raw Ethernet frame carrying an ARP "who has
// dstIP" request (RFC 826) - see arpSweep for the matching reply parser.
func buildARPRequest(srcMAC net.HardwareAddr, srcIP, dstIP net.IP) []byte {
	frame := make([]byte, 42)

	copy(frame[0:6], broadcastMAC)
	copy(frame[6:12], srcMAC)
	binary.BigEndian.PutUint16(frame[12:14], unix.ETH_P_ARP)

	binary.BigEndian.PutUint16(frame[14:16], 1)      // htype: ethernet
	binary.BigEndian.PutUint16(frame[16:18], 0x0800) // ptype: ipv4
	frame[18] = 6                                    // hlen
	frame[19] = 4                                    // plen
	binary.BigEndian.PutUint16(frame[20:22], 1)      // oper: request
	copy(frame[22:28], srcMAC)                       // sender hw addr
	copy(frame[28:32], srcIP)                        // sender proto addr
	// frame[32:38] target hw addr left zeroed (unknown - that's the point)
	copy(frame[38:42], dstIP) // target proto addr

	return frame
}
