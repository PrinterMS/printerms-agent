package discovery

import (
	"fmt"
	"net"
	"slices"
	"strings"
)

const maxReportedSubnets = 16

var virtualInterfacePrefixes = []string{
	"docker", "veth", "br-", "virbr", "tun", "tap", "utun", "wg", "tailscale", "zt",
	"vmnet", "vboxnet", "kube", "cni", "flannel", "cali",
}

func LocalIPv4Subnets() []string {
	interfaces, err := PhysicalLANInterfaces()
	if err != nil {
		return nil
	}
	var addresses []net.Addr
	for _, iface := range interfaces {
		interfaceAddresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		addresses = append(addresses, interfaceAddresses...)
	}
	return privateIPv4Subnets(addresses)
}

func PhysicalLANInterfaces() ([]*net.Interface, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	result := make([]*net.Interface, 0, len(interfaces))
	for index := range interfaces {
		iface := &interfaces[index]
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 ||
			iface.Flags&net.FlagPointToPoint != 0 || isVirtualInterface(iface.Name) {
			continue
		}
		result = append(result, iface)
	}
	return result, nil
}

func privateIPv4Subnets(addresses []net.Addr) []string {
	seen := map[string]bool{}
	subnets := []string{}
	for _, address := range addresses {
		network, ok := address.(*net.IPNet)
		if !ok {
			continue
		}
		ip4 := network.IP.To4()
		if ip4 == nil || !ip4.IsPrivate() {
			continue
		}
		subnet := fmt.Sprintf("%d.%d.%d.0/24", ip4[0], ip4[1], ip4[2])
		if seen[subnet] {
			continue
		}
		seen[subnet] = true
		subnets = append(subnets, subnet)
		if len(subnets) == maxReportedSubnets {
			break
		}
	}
	return subnets
}

func isVirtualInterface(name string) bool {
	name = strings.ToLower(name)
	return slices.ContainsFunc(virtualInterfacePrefixes, func(prefix string) bool {
		return strings.HasPrefix(name, prefix)
	})
}
