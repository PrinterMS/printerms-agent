package discovery

import (
	"fmt"
	"net"
	"strings"
	"testing"
)

func TestPrivateIPv4SubnetsKeepsDistinctPrivateNetworks(t *testing.T) {
	parse := func(cidr string) net.Addr {
		ip, network, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		network.IP = ip
		return network
	}
	got := privateIPv4Subnets([]net.Addr{
		parse("192.168.1.77/24"), parse("192.168.1.12/24"), parse("10.20.30.40/16"),
		parse("8.8.8.8/24"), parse("fd00::1/64"), &net.IPAddr{IP: net.ParseIP("192.168.9.9")},
	})
	if strings.Join(got, ",") != "192.168.1.0/24,10.20.30.0/24" {
		t.Fatalf("subnets=%v", got)
	}
}

func TestPrivateIPv4SubnetsIsBounded(t *testing.T) {
	var addresses []net.Addr
	for third := range 40 {
		ip, network, _ := net.ParseCIDR(fmt.Sprintf("10.0.%d.5/24", third))
		network.IP = ip
		addresses = append(addresses, network)
	}
	if got := privateIPv4Subnets(addresses); len(got) != maxReportedSubnets {
		t.Fatalf("subnet count=%d want %d", len(got), maxReportedSubnets)
	}
	_ = LocalIPv4Subnets()
}
