package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Port struct {
	Number  int    `json:"port"`
	Service string `json:"service"`
	Banner  string `json:"banner,omitempty"`
	Network bool   `json:"network,omitempty"` // for this machine: other devices can reach it too
}

type Report struct {
	Host    string    `json:"host"`
	Address string    `json:"address"`
	Scope   string    `json:"scope"` // machine, private or public
	Time    time.Time `json:"time"`
	Scanned []int     `json:"scanned"`
	Open    []Port    `json:"open"`
}

type Options struct {
	Ports   []int
	Workers int
	Timeout time.Duration
	Banners bool
}

func scope(ip net.IP) string {
	switch {
	case ip.IsLoopback():
		return "machine"
	case ip.IsPrivate(), ip.IsLinkLocalUnicast():
		return "private"
	}
	return "public"
}

// resolve accepts one host name or address. Ranges are refused: this tool checks machines you know by name.
func resolve(ctx context.Context, host string) (net.IP, error) {
	if strings.ContainsAny(host, "/*") {
		return nil, fmt.Errorf("%q is not a single host. Use a name or address without https:// or a range", host)
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("could not find %s", host)
	}
	for _, a := range addrs {
		if a.IP.To4() != nil {
			return a.IP, nil
		}
	}
	return addrs[0].IP, nil
}

// lanAddress is this machine's address on its own network.
func lanAddress() string {
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsPrivate() {
			return n.IP.String()
		}
	}
	return ""
}

func reachable(ctx context.Context, address string, port int, timeout time.Duration) (net.Conn, bool) {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(address, strconv.Itoa(port)))
	return conn, err == nil
}

func Scan(ctx context.Context, host string, o Options, progress func(done, total int)) (Report, error) {
	ip, err := resolve(ctx, host)
	if err != nil {
		return Report{}, err
	}
	r := Report{Host: host, Address: ip.String(), Scope: scope(ip), Time: time.Now().UTC().Truncate(time.Second), Scanned: o.Ports, Open: []Port{}}
	lan := ""
	if r.Scope == "machine" {
		lan = lanAddress()
	}
	jobs, done := make(chan int), 0
	var wg sync.WaitGroup
	var mu sync.Mutex
	for i := 0; i < o.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := range jobs {
				conn, ok := reachable(ctx, r.Address, n, o.Timeout)
				var p Port
				if ok {
					p = Port{Number: n, Service: Catalog[n].Name}
					if o.Banners {
						p.Banner = banner(conn, host, n)
					}
					conn.Close()
					if lan != "" {
						if c, open := reachable(ctx, lan, n, o.Timeout); open {
							p.Network = true
							c.Close()
						}
					}
				}
				mu.Lock()
				if ok {
					r.Open = append(r.Open, p)
				}
				done++
				if progress != nil {
					progress(done, len(o.Ports))
				}
				mu.Unlock()
			}
		}()
	}
feed:
	for _, n := range o.Ports {
		select {
		case jobs <- n:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	sort.Slice(r.Open, func(a, b int) bool { return r.Open[a].Number < r.Open[b].Number })
	return r, ctx.Err()
}

// banner reads what a service says about itself. Quiet services get one ordinary HTTP request and nothing else.
func banner(conn net.Conn, host string, port int) string {
	buf := make([]byte, 1024)
	if port != 443 && port != 8443 {
		conn.SetDeadline(time.Now().Add(700 * time.Millisecond))
		if n, _ := conn.Read(buf); n > 0 {
			return clean(string(buf[:n]))
		}
	} else {
		// The certificate is not checked here: the connection only asks for the server name.
		t := tls.Client(conn, &tls.Config{ServerName: host, InsecureSkipVerify: true})
		t.SetDeadline(time.Now().Add(3 * time.Second))
		if t.Handshake() != nil {
			return ""
		}
		conn = t
	}
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	fmt.Fprintf(conn, "HEAD / HTTP/1.1\r\nHost: %s\r\nUser-Agent: ae-ports\r\nConnection: close\r\n\r\n", host)
	n, _ := conn.Read(buf)
	reply := string(buf[:n])
	if !strings.HasPrefix(reply, "HTTP/") {
		return ""
	}
	for _, line := range strings.Split(reply, "\r\n") {
		if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(k, "server") {
			return clean("HTTP, " + strings.TrimSpace(v))
		}
	}
	return "HTTP"
}

// clean keeps the first line and drops control characters, so a server cannot write to your terminal.
func clean(s string) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "\n")
	s = strings.Map(func(r rune) rune {
		if r < 32 || r > 126 {
			return -1
		}
		return r
	}, s)
	if len(s) > 60 {
		s = s[:57] + "..."
	}
	return strings.TrimSpace(s)
}
