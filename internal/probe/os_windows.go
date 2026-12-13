package probe

import (
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// getOSInfo returns a human-readable OS description, plus the OS build
// number and UBR (the MSRC-comparable patch level, "10.0.<build>.<ubr>").
func getOSInfo() (pretty, distroID, versionID, buildNumber, ubr string, err error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.READ)
	if err != nil {
		return "", "", "", "", "", fmt.Errorf("open registry key: %w", err)
	}
	defer key.Close()

	productName, _, err := key.GetStringValue("ProductName")
	if err != nil {
		return "", "", "", "", "", fmt.Errorf("read ProductName: %w", err)
	}

	buildStr, _, buildErr := key.GetStringValue("CurrentBuildNumber")
	ubrVal, _, ubrErr := key.GetIntegerValue("UBR")
	if buildErr == nil && ubrErr == nil {
		buildNumber = buildStr
		ubr = strconv.FormatUint(ubrVal, 10)
	}

	// https://learn.microsoft.com/en-us/answers/questions/9caecafa-61f1-4ca9-a7f6-602916b0cde3/in-the-official-version-of-windows-11-why-the-key
	if buildNum, err := strconv.Atoi(buildStr); err == nil && buildNum >= 22000 {
		productName = strings.Replace(productName, "Windows 10", "Windows 11", 1)
	}

	info := productName

	if displayVersion, _, err := key.GetStringValue("DisplayVersion"); err == nil {
		info += " " + displayVersion
	}

	if buildNumber != "" {
		info += " (OS Build " + buildNumber + "." + ubr + ")"
	}

	return info, "", "", buildNumber, ubr, nil
}
