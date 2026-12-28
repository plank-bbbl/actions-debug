package main

import (
	"context"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// Termux has no usable /etc/resolv.conf, so Go's pure resolver falls
// back to [::1]:53 and every GitHub request dies with
// "dial tcp: lookup github.com on [::1]:53: read udp ... connection
// refused" (seen on a real phone, v0.2.0). Fix: resolve through
// public IPv4 DNS (8.8.8.8, fallback 1.1.1.1) and dial tcp4 only.
// Set ACTIONS_DEBUG_DNS=system to use the OS resolver instead, or
// ACTIONS_DEBUG_DNS=host[:port][,host...] for custom DNS servers.

func dnsServers() []string {
	v := strings.TrimSpace(os.Getenv("ACTIONS_DEBUG_DNS"))
	if v == "system" {
		return nil
	}
	if v != "" {
		var out []string
		for _, s := range strings.Split(v, ",") {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			if _, _, err := net.SplitHostPort(s); err != nil {
				s = net.JoinHostPort(s, "53")
			}
			out = append(out, s)
		}
		if len(out) > 0 {
			return out
		}
	}
	return []string{"8.8.8.8:53", "1.1.1.1:53"}
}

func ipv4Resolver() *net.Resolver {
	servers := dnsServers()
	if servers == nil {
		return net.DefaultResolver
	}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: 5 * time.Second}
			var lastErr error
			for _, server := range servers {
				conn, err := d.DialContext(ctx, "udp4", server)
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
}

// httpClient is the one client constructor for all GitHub traffic
// (device flow + API): IPv4-only dialing with the resolver above,
// proxy env still honored via the cloned default transport.
func httpClient(timeout time.Duration) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	dialer := &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
		Resolver:  ipv4Resolver(),
	}
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network == "tcp" {
			network = "tcp4"
		}
		return dialer.DialContext(ctx, network, addr)
	}
	transport.ForceAttemptHTTP2 = true
	return &http.Client{Timeout: timeout, Transport: transport}
}
