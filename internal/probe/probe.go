package probe

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"dp/internal/protocol"
)

type state int

// TODO make this an env var?
const defaultDiscoverInterval = 10 * time.Second

const (
	connecting state = iota
	connected
)

type Probe struct {
	discoverInterval time.Duration
	sendInterval     time.Duration
	state            state
	serverAddr       string
	secret           string
	stop             <-chan struct{}
}

func New(stop <-chan struct{}, serverAddr string, sendInterval time.Duration, secret string) *Probe {
	p := &Probe{
		discoverInterval: defaultDiscoverInterval,
		secret:           secret,
		stop:             stop,
	}
	if serverAddr != "" {
		p.serverAddr = fmt.Sprintf("%s:%d", serverAddr, protocol.DiscoverPort)
		p.sendInterval = sendInterval
		p.state = connected
	}
	return p
}

func (p *Probe) stopped() bool {
	select {
	case <-p.stop:
		return true
	default:
		return false
	}
}

func (p *Probe) Start() {
	for {
		var cont bool
		var err error

		switch p.state {
		case connecting:
			cont, err = p.runConnecting()
		case connected:
			cont = p.runConnected()
		}

		if err != nil {
			slog.Error("probe", "err", err)
		}
		if !cont {
			return
		}
	}
}

func (p *Probe) runConnecting() (bool, error) {
	pc, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		return true, fmt.Errorf("discover: listen: %w", err)
	}
	defer pc.Close()

	broadcastAddr := fmt.Sprintf("255.255.255.255:%d", protocol.DiscoverPort)
	dst, err := net.ResolveUDPAddr("udp4", broadcastAddr)
	if err != nil {
		return true, fmt.Errorf("discover: resolve broadcast addr: %w", err)
	}

	send := func() {
		if _, err := pc.WriteTo([]byte(protocol.Discover), dst); err != nil {
			slog.Error("discover: send", "err", err)
		}
	}

	buf := make([]byte, 1024)
	for {
		if p.stopped() {
			return false, nil
		}

		send()

		if err := pc.SetReadDeadline(time.Now().Add(p.discoverInterval)); err != nil {
			return true, fmt.Errorf("discover: set read deadline: %w", err)
		}

		n, from, err := pc.ReadFrom(buf)
		slog.Debug("discover: read", "n", n, "from", from)
		if err != nil {
			// deadline read timeout
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			slog.Error("discover: read", "err", err)
			continue
		}

		tag, body, _ := strings.Cut(string(buf[:n]), "\n")
		if tag != protocol.Welcome {
			slog.Warn("discover: unexpected message tag", "tag", tag)
			continue
		}

		interval, err := strconv.Atoi(body)
		if err != nil {
			slog.Error("discover: bad welcome", "err", err)
			continue
		}
		slog.Info("discover: received sendInterval", "interval", interval)

		serverIP := from.(*net.UDPAddr).IP.String()

		p.sendInterval = time.Duration(interval) * time.Second
		p.serverAddr = fmt.Sprintf("%s:%d", serverIP, protocol.DiscoverPort)
		p.state = connected
		return true, nil
	}
}

// runConnected reports installed apps to the server every sendInterval.
// send returns false when the server itself appears unreachable (dial/write
// failure), which sends the probe back to connecting to rediscover it.
// other errors (local system lookups) just skip that tick and retry later.
func (p *Probe) runConnected() bool {
	send := func() bool {
		apps, err := getInstalledApps()
		if err != nil {
			slog.Error("connected: installed apps", "err", err)
			return true
		}
		osInfo, distroID, versionID, buildNumber, ubr, err := getOSInfo()
		if err != nil {
			slog.Error("connected: os info", "err", err)
			return true
		}
		conn, err := net.Dial("tcp4", p.serverAddr)
		if err != nil {
			slog.Error("connected: dial server", "err", err)
			return false
		}
		defer conn.Close()

		localIP := conn.LocalAddr().(*net.TCPAddr).IP
		mac, err := localMAC(localIP)
		if err != nil {
			slog.Error("connected: mac address", "err", err)
			return true
		}

		hostname, err := os.Hostname()
		if err != nil {
			slog.Error("connected: hostname", "err", err)
			return true
		}

		appLines := make([]string, len(apps))
		for i, a := range apps {
			appLines[i] = a.Name + "\t" + a.Version + "\t" + a.Source
		}

		osLine := osInfo + "\t" + distroID + "\t" + versionID + "\t" + buildNumber + "\t" + ubr
		body := protocol.AppInfo + "\n" + hostname + "\n" + mac + "\n" + osLine + "\n" + strings.Join(appLines, "\n")

		var sig string
		if p.secret != "" {
			h := hmac.New(sha256.New, []byte(p.secret))
			h.Write([]byte(body))
			sig = hex.EncodeToString(h.Sum(nil))
		}

		slog.Info("sending installed app info", "server", p.serverAddr)
		msg := sig + "\n" + body
		if _, err := conn.Write([]byte(msg)); err != nil {
			slog.Error("connected: send", "err", err)
			return false
		}
		return true
	}

	if !send() {
		p.state = connecting
		return true
	}

	ticker := time.NewTicker(p.sendInterval)
	defer ticker.Stop()

	for {
		select {
		case <-p.stop:
			return false
		case <-ticker.C:
			if !send() {
				p.state = connecting
				return true
			}
		}
	}
}
