package probe

import (
	"fmt"
	"net"
)

// localMAC returns the hardware address of whichever interface owns ip -
// the IP the probe is actually using to reach the server (see runConnected),
// so the MAC we report matches the address the server records this device under.
func localMAC(ip net.IP) (string, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}

	for _, iface := range interfaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipnet, ok := addr.(*net.IPNet)
			if ok && ipnet.IP.Equal(ip) {
				return iface.HardwareAddr.String(), nil
			}
		}
	}

	return "", fmt.Errorf("no interface found with address %s", ip)
}
