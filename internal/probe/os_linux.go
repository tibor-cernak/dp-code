package probe

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

// getOSInfo reads /etc/os-release. distroID/versionID (e.g. "fedora"/"43",
// "debian"/"12") are the server's CVE feed lookup key - Greenbone's Notus
// feed files are named "<distro>_<version>.notus", keyed by VERSION_ID, not
// VERSION_CODENAME.
func getOSInfo() (pretty, distroID, versionID, buildNumber, ubr string, err error) {
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return "", "", "", "", "", fmt.Errorf("open os-release: %w", err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		key, value, ok := strings.Cut(scanner.Text(), "=")
		if !ok {
			continue
		}
		value = strings.Trim(value, `"`)
		switch key {
		case "PRETTY_NAME":
			pretty = value
		case "ID":
			distroID = value
		case "VERSION_ID":
			versionID = value
		}
	}
	if err := scanner.Err(); err != nil {
		return "", "", "", "", "", fmt.Errorf("read os-release: %w", err)
	}
	if pretty == "" {
		return "", "", "", "", "", fmt.Errorf("PRETTY_NAME not found in os-release")
	}
	return pretty, distroID, versionID, "", "", nil
}
