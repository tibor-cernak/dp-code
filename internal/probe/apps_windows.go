package probe

import (
	"fmt"

	"golang.org/x/sys/windows/registry"

	"dp/internal/protocol"
)

var uninstallKeys = []string{
	`SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`,
	`SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`,
}

func getInstalledApps() ([]protocol.App, error) {
	var apps []protocol.App

	for _, path := range uninstallKeys {
		key, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.READ)
		if err != nil {
			continue
		}

		names, err := key.ReadSubKeyNames(-1)
		key.Close()
		if err != nil {
			return nil, fmt.Errorf("read uninstall subkeys: %w", err)
		}

		for _, name := range names {
			subKey, err := registry.OpenKey(registry.LOCAL_MACHINE, path+`\`+name, registry.READ)
			if err != nil {
				continue
			}

			displayName, _, err := subKey.GetStringValue("DisplayName")
			if err != nil {
				subKey.Close()
				continue
			}
			displayVersion, _, _ := subKey.GetStringValue("DisplayVersion")
			subKey.Close()

			apps = append(apps, protocol.App{Name: displayName, Version: displayVersion})
		}
	}

	return apps, nil
}
