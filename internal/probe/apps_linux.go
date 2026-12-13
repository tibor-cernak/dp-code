package probe

import (
	"fmt"
	"os/exec"
	"strings"

	"dp/internal/protocol"
)

var packageManagers = []struct {
	bin  string
	args []string
}{
	{"dpkg-query", []string{"-f", "${Package} ${Version} ${source:Package}\n", "-W"}},
	{"rpm", []string{"-qa", "--qf", "%{NAME} %{VERSION}-%{RELEASE}\n"}},
	{"pacman", []string{"-Q"}},
}

func getInstalledApps() ([]protocol.App, error) {
	for _, pm := range packageManagers {
		path, err := exec.LookPath(pm.bin)
		if err != nil {
			continue
		}

		out, err := exec.Command(path, pm.args...).Output()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", pm.bin, err)
		}

		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		apps := make([]protocol.App, len(lines))
		for i, line := range lines {
			name, rest, _ := strings.Cut(line, " ")
			version, source, _ := strings.Cut(rest, " ")
			apps[i] = protocol.App{Name: name, Version: version, Source: source}
		}
		return apps, nil
	}
	return nil, fmt.Errorf("no supported package manager found")
}
