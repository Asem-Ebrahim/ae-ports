// AE Ports checks which ports are open on your servers and points out the ones that should be closed.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"time"
)

const version = "0.1.0"

const logo = `
          ______  ____________
         / /\   \ \____________\
        / /  \   \  _________
       / / /\ \   \ \_________\
      / / /__\ \   \  ____________
     /_/ /____\ \___\ \____________\
`

const usage = `AE Ports checks which ports are open on your servers and what should be closed.

  ae-ports                               check this computer
  ae-ports example.com                   check a server
  ae-ports example.com --allow 22,80,443 warn about anything else
  ae-ports example.com --save web.json   remember the result
  ae-ports example.com --compare web.json show what changed since then

`

type palette bool

func (p palette) paint(code, s string) string {
	if !p {
		return s
	}
	return "\033[" + code + "m" + s + "\033[0m"
}
func (p palette) bold(s string) string { return p.paint("1", s) }
func (p palette) dim(s string) string  { return p.paint("90", s) }
func (p palette) blue(s string) string { return p.paint("94", s) }
func (p palette) good(s string) string { return p.paint("92", s) }
func (p palette) warn(s string) string { return p.paint("93", s) }
func (p palette) bad(s string) string  { return p.paint("91", s) }

// parsePorts reads lists and ranges such as 22,80,8000-8100.
func parsePorts(s string) ([]int, error) {
	seen, out := map[int]bool{}, []int{}
	for _, part := range strings.Split(s, ",") {
		from, to, ranged := strings.Cut(strings.TrimSpace(part), "-")
		a, err := strconv.Atoi(from)
		b := a
		if err == nil && ranged {
			b, err = strconv.Atoi(to)
		}
		if err != nil || a < 1 || b > 65535 || a > b {
			return nil, fmt.Errorf("%q is not a port or range from 1 to 65535", part)
		}
		for n := a; n <= b; n++ {
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	sort.Ints(out)
	return out, nil
}

func set(ports []int) map[int]bool {
	m := make(map[int]bool, len(ports))
	for _, p := range ports {
		m[p] = true
	}
	return m
}

// verdict judges one open port for where it can be reached from.
func verdict(r Report, p Port, allowed map[int]bool) (Risk, string) {
	s, known := Catalog[p.Number]
	if len(allowed) > 0 {
		if allowed[p.Number] {
			return Normal, ""
		}
		why := s.Why
		if why == "" {
			why = "Close it or add it to the list."
		}
		return Danger, "Not on your allowed list. " + why
	}
	if r.Scope == "machine" && !p.Network {
		return Normal, "Only this computer can reach it."
	}
	if !known {
		return Check, "Find out which program uses it."
	}
	risk, why := s.Risk, s.Why
	if r.Scope != "public" && risk == Danger {
		risk = Check
	}
	if r.Scope == "machine" && risk == Check {
		why = "Other devices on your network may reach it. " + why
	}
	return risk, why
}

type change struct{ opened, closed []int }

// compare only looks at ports that both scans covered.
func compare(before, now Report) change {
	var c change
	was, is, hadScanned, hasScanned := map[int]bool{}, map[int]bool{}, set(before.Scanned), set(now.Scanned)
	for _, p := range before.Open {
		was[p.Number] = true
	}
	for _, p := range now.Open {
		is[p.Number] = true
		if !was[p.Number] && hadScanned[p.Number] {
			c.opened = append(c.opened, p.Number)
		}
	}
	for _, p := range before.Open {
		if !is[p.Number] && hasScanned[p.Number] {
			c.closed = append(c.closed, p.Number)
		}
	}
	return c
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

func name(n int) string {
	if s := Catalog[n].Name; s != "" {
		return fmt.Sprintf("%d (%s)", n, s)
	}
	return strconv.Itoa(n)
}

// show prints the report and returns how many ports need closing.
func show(w io.Writer, r Report, allowed map[int]bool, c palette) int {
	where := map[string]string{"machine": "this computer", "private": "private network", "public": "public internet"}[r.Scope]
	fmt.Fprintf(w, "\n  %s  %s\n", c.bold(r.Host), c.dim(r.Address+", "+where))
	fmt.Fprintf(w, "  %s\n\n", c.dim(fmt.Sprintf("%s checked, %d open", plural(len(r.Scanned), "port"), len(r.Open))))
	if len(r.Open) == 0 {
		fmt.Fprintf(w, "  Nothing answered. The ports are closed, or a firewall is hiding them.\n\n")
		return 0
	}
	danger, check := 0, 0
	for _, p := range r.Open {
		risk, why := verdict(r, p, allowed)
		tag := c.good("OK     ")
		switch risk {
		case Danger:
			tag = c.bad("CLOSE  ")
			danger++
		case Check:
			tag = c.warn("CHECK  ")
			check++
		}
		service := p.Service
		if service == "" {
			service = "Unknown service"
		}
		fmt.Fprintf(w, "  %s%-7d%-26s%s\n", tag, p.Number, service, c.dim(p.Banner))
		if why != "" {
			fmt.Fprintf(w, "         %s\n", c.dim(why))
		}
	}
	fmt.Fprintln(w)
	switch {
	case danger > 0:
		fmt.Fprintf(w, "  %s\n\n", c.bad(plural(danger, "port")+" should be closed."))
	case check > 0:
		fmt.Fprintf(w, "  %s\n\n", c.warn(plural(check, "port")+" to check. Close what you do not use."))
	default:
		fmt.Fprintf(w, "  %s\n\n", c.good("Nothing here needs closing."))
	}
	return danger
}

func run(args []string, stdout, stderr io.Writer, terminal bool) int {
	fs := flag.NewFlagSet("ae-ports", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ports := fs.String("ports", "", "ports to check, such as 22,80,8000-8100 (default: 64 common ports)")
	all := fs.Bool("all", false, "check all 65535 ports")
	allow := fs.String("allow", "", "ports that may be open; anything else is reported")
	save := fs.String("save", "", "save the result to a file")
	against := fs.String("compare", "", "compare with a saved result")
	asJSON := fs.Bool("json", false, "print the result as JSON")
	timeout := fs.Duration("timeout", time.Second, "how long to wait for each port")
	workers := fs.Int("workers", 100, "ports checked at the same time, up to 500")
	quiet := fs.Bool("no-banner", false, "do not ask services what they are")
	plain := fs.Bool("no-color", false, "print without colours")
	showVersion := fs.Bool("version", false, "print the version")
	fs.Usage = func() { fmt.Fprint(stderr, usage); fs.PrintDefaults() }

	// Options may come before or after the host.
	hosts := []string{}
	for rest := args; ; {
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		if fs.NArg() == 0 {
			break
		}
		hosts, rest = append(hosts, fs.Arg(0)), fs.Args()[1:]
	}
	fail := func(err error) int { fmt.Fprintf(stderr, "  %v\n", err); return 2 }
	if *showVersion {
		fmt.Fprintln(stdout, "AE Ports "+version)
		return 0
	}
	if len(hosts) == 0 {
		hosts = []string{"localhost"}
	}
	if len(hosts) > 1 {
		return fail(errors.New("check one host at a time"))
	}
	if *workers < 1 || *workers > 500 {
		return fail(errors.New("--workers must be between 1 and 500"))
	}
	list := make([]int, 0, len(Catalog))
	for n := range Catalog {
		list = append(list, n)
	}
	var allowed map[int]bool
	var err error
	if *allow != "" {
		extra, err := parsePorts(*allow)
		if err != nil {
			return fail(err)
		}
		allowed = set(extra)
		for _, n := range extra {
			if _, ok := Catalog[n]; !ok {
				list = append(list, n)
			}
		}
	}
	sort.Ints(list)
	if *all {
		*ports = "1-65535"
	}
	if *ports != "" {
		if list, err = parsePorts(*ports); err != nil {
			return fail(err)
		}
	}
	var before Report
	if *against != "" {
		data, err := os.ReadFile(*against)
		if err == nil {
			err = json.Unmarshal(data, &before)
		}
		if err != nil {
			return fail(fmt.Errorf("could not read %s", *against))
		}
	}

	c := palette(terminal && !*plain && os.Getenv("NO_COLOR") == "")
	if !*asJSON {
		fmt.Fprint(stdout, c.blue(logo))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	var progress func(int, int)
	if terminal && !*asJSON {
		progress = func(done, total int) {
			if done%50 == 0 || done == total {
				fmt.Fprintf(stdout, "\r  Checking %d of %d ", done, total)
			}
			if done == total {
				fmt.Fprint(stdout, "\r"+strings.Repeat(" ", 40)+"\r")
			}
		}
	}
	r, err := Scan(ctx, hosts[0], Options{Ports: list, Workers: *workers, Timeout: *timeout, Banners: !*quiet}, progress)
	if errors.Is(err, context.Canceled) {
		fmt.Fprintln(stderr, "\n  Stopped.")
		return 130
	}
	if err != nil {
		return fail(err)
	}
	if *against != "" && before.Host != r.Host {
		return fail(fmt.Errorf("%s is a result for %s, not %s", *against, before.Host, r.Host))
	}
	code := 0
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.Encode(r)
		for _, p := range r.Open {
			if risk, _ := verdict(r, p, allowed); risk == Danger {
				code = 1
			}
		}
	} else if show(stdout, r, allowed, c) > 0 {
		code = 1
	}
	if *against != "" {
		d := compare(before, r)
		if len(d.opened) > 0 {
			code = 1
		}
		if !*asJSON {
			fmt.Fprintf(stdout, "  %s\n", c.bold("Since "+before.Time.Local().Format("2 Jan 2006 15:04")))
			for _, n := range d.opened {
				fmt.Fprintf(stdout, "    %s\n", c.bad("Opened "+name(n)))
			}
			for _, n := range d.closed {
				fmt.Fprintf(stdout, "    %s\n", c.good("Closed "+name(n)))
			}
			if len(d.opened)+len(d.closed) == 0 {
				fmt.Fprintln(stdout, "    Nothing changed.")
			}
			fmt.Fprintln(stdout)
		}
	}
	if *save != "" {
		data, _ := json.MarshalIndent(r, "", "  ")
		if err := os.WriteFile(*save, append(data, '\n'), 0o600); err != nil {
			return fail(fmt.Errorf("could not save %s", *save))
		}
		if !*asJSON {
			fmt.Fprintf(stdout, "  Saved to %s\n\n", *save)
		}
	}
	return code
}

func main() {
	info, err := os.Stdout.Stat()
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, err == nil && info.Mode()&os.ModeCharDevice != 0))
}
