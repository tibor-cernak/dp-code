package main

import (
	"dp/internal/logging"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/kardianos/service"

	"dp/internal/probe"
)

type program struct {
	stop         chan struct{}
	serverAddr   string
	sendInterval time.Duration
	secret       string
}

func (p *program) Start(s service.Service) error {
	p.stop = make(chan struct{})
	pr := probe.New(p.stop, p.serverAddr, p.sendInterval, p.secret)
	go pr.Start()
	return nil
}

func (p *program) Stop(s service.Service) error {
	close(p.stop)
	return nil
}

func main() {
	exe, err := os.Executable()
	if err != nil {
		// will be seen only when run manually from terminal
		fmt.Fprintln(os.Stderr, "find executable path:", err)
		os.Exit(1)
	}
	exeDir := filepath.Dir(exe)
	config := loadConfig(filepath.Join(exeDir, "probe.conf"))

	intervalDefault := 30
	if v, err := strconv.Atoi(config["interval"]); err == nil {
		intervalDefault = v
	}

	var serverAddr string
	var intervalSeconds int
	var secret string
	flag.StringVar(&serverAddr, "server", config["server"], "known server address - skips broadcast discovery and dials this directly")
	flag.IntVar(&intervalSeconds, "interval", intervalDefault, "send interval in seconds, used only when -server is set")
	flag.StringVar(&secret, "secret", config["secret"], "shared secret - signs reports with HMAC so the server can verify they're genuine; must match the server's -secret")
	flag.Parse()

	if flag.NArg() > 1 {
		// flags must come before the action.
		fmt.Fprintln(os.Stderr, "unrecognized extra arguments after action:", flag.Args()[1:])
		os.Exit(1)
	}

	logFile, err := logging.Setup(filepath.Join(exeDir, "probe"))
	if err != nil {
		// will be seen only when run manually from terminal
		fmt.Fprintln(os.Stderr, "logging:", err)
		os.Exit(1)
	}
	defer logFile.Close()

	explicit := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) { explicit[f.Name] = true })

	var arguments []string
	if explicit["server"] {
		arguments = append(arguments, "-server", serverAddr)
	}
	if explicit["interval"] {
		arguments = append(arguments, "-interval", strconv.Itoa(intervalSeconds))
	}
	if explicit["secret"] {
		arguments = append(arguments, "-secret", secret)
	}

	svcConfig := &service.Config{
		Name:        "dp-probe",
		DisplayName: "DP Probe",
		Description: "Reports device presence and installed apps to the dp server.",
		Arguments:   arguments,
	}

	prg := &program{serverAddr: serverAddr, sendInterval: time.Duration(intervalSeconds) * time.Second, secret: secret}
	s, err := service.New(prg, svcConfig)
	if err != nil {
		slog.Error("new service", "err", err)
		os.Exit(1)
	}

	if action := flag.Arg(0); action != "" {
		if err := service.Control(s, action); err != nil {
			slog.Error("service control", "err", err)
			os.Exit(1)
		}
		return
	}

	if err := s.Run(); err != nil {
		slog.Error("service run", "err", err)
		os.Exit(1)
	}
}
