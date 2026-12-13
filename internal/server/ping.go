package server

import (
	"net"
	"os"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

const pingTimeout = 2 * time.Second

// pingHost sends an unprivileged ICMP echo request and reports whether it got a reply
func pingHost(address string) (bool, error) {
	conn, err := icmp.ListenPacket("udp4", "0.0.0.0")
	if err != nil {
		return false, err
	}
	defer conn.Close()

	msg := icmp.Message{
		Type: ipv4.ICMPTypeEcho,
		Code: 0,
		Body: &icmp.Echo{
			ID:   os.Getpid() & 0xffff,
			Seq:  1,
			Data: []byte("dp-ping"),
		},
	}
	b, err := msg.Marshal(nil)
	if err != nil {
		return false, err
	}

	dst, err := net.ResolveIPAddr("ip4", address)
	if err != nil {
		return false, err
	}

	if _, err := conn.WriteTo(b, &net.UDPAddr{IP: dst.IP}); err != nil {
		return false, err
	}

	if err := conn.SetReadDeadline(time.Now().Add(pingTimeout)); err != nil {
		return false, err
	}

	reply := make([]byte, 1500)
	n, _, err := conn.ReadFrom(reply)
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return false, nil
		}
		return false, err
	}

	parsed, err := icmp.ParseMessage(1, reply[:n])
	if err != nil {
		return false, err
	}

	return parsed.Type == ipv4.ICMPTypeEchoReply, nil
}
