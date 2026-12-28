package main

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestDNSServersDefaultIPv4(t *testing.T) {
	t.Setenv("ACTIONS_DEBUG_DNS", "")
	got := dnsServers()
	want := []string{"8.8.8.8:53", "1.1.1.1:53"}
	if len(got) != len(want) {
		t.Fatalf("dnsServers() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("dnsServers() = %v, want %v", got, want)
		}
	}
}

func TestDNSServersCustomAndSystem(t *testing.T) {
	t.Setenv("ACTIONS_DEBUG_DNS", "9.9.9.9, 223.5.5.5:5353")
	got := dnsServers()
	if len(got) != 2 || got[0] != "9.9.9.9:53" || got[1] != "223.5.5.5:5353" {
		t.Fatalf("custom dnsServers() = %v", got)
	}
	t.Setenv("ACTIONS_DEBUG_DNS", "system")
	if got := dnsServers(); got != nil {
		t.Fatalf("system dnsServers() = %v, want nil", got)
	}
	if ipv4Resolver() != net.DefaultResolver {
		t.Fatal("system mode should use net.DefaultResolver")
	}
}

func TestResolverDialUsesUDP4PublicDNS(t *testing.T) {
	t.Setenv("ACTIONS_DEBUG_DNS", "")
	r := ipv4Resolver()
	if !r.PreferGo {
		t.Fatal("resolver must PreferGo so Termux resolv.conf is ignored")
	}
	// The resolver's Dial must ignore the [::1]:53 address Go would
	// otherwise use and reach a public IPv4 DNS server instead.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := r.Dial(ctx, "udp", "[::1]:53")
	if err != nil {
		t.Skipf("no outbound UDP in this environment: %v", err)
	}
	defer conn.Close()
	remote := conn.RemoteAddr().String()
	if remote != "8.8.8.8:53" && remote != "1.1.1.1:53" {
		t.Fatalf("resolver dialed %s, want 8.8.8.8:53 or 1.1.1.1:53", remote)
	}
}

func TestHTTPClientHasIPv4Transport(t *testing.T) {
	c := httpClient(30 * time.Second)
	if c.Timeout != 30*time.Second {
		t.Fatalf("timeout = %v", c.Timeout)
	}
	if c.Transport == nil {
		t.Fatal("transport must be set (IPv4 dialer), not default")
	}
}
