package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// serve opens a local port that greets each visitor.
func serve(t *testing.T, greeting string) (int, func()) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			fmt.Fprint(c, greeting)
			c.Close()
		}
	}()
	stop := func() { l.Close() }
	t.Cleanup(stop)
	return l.Addr().(*net.TCPAddr).Port, stop
}

func try(args ...string) (int, string, string) {
	var out, err bytes.Buffer
	code := run(args, &out, &err, false)
	return code, out.String(), err.String()
}

func TestParsePorts(t *testing.T) {
	got, err := parsePorts("80, 22,8000-8002,80")
	if err != nil || !reflect.DeepEqual(got, []int{22, 80, 8000, 8001, 8002}) {
		t.Fatal(got, err)
	}
	for _, bad := range []string{"", "0", "70000", "9-3", "x", "1-", "-5"} {
		if _, err := parsePorts(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestFindsOpenPortAndBanner(t *testing.T) {
	open, _ := serve(t, "SSH-2.0-Test\r\nsecond line")
	closed, stop := serve(t, "")
	stop()
	code, out, _ := try("127.0.0.1", "--ports", fmt.Sprintf("%d,%d", open, closed), "--json")
	var r Report
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatal(err, out)
	}
	if code != 0 || len(r.Open) != 1 || r.Open[0].Number != open || r.Open[0].Banner != "SSH-2.0-Test" || r.Open[0].Network {
		t.Fatalf("code %d, %+v", code, r.Open)
	}
}

func TestAllowList(t *testing.T) {
	p, _ := serve(t, "hi")
	n := strconv.Itoa(p)
	if code, _, _ := try("127.0.0.1", "--ports", n, "--allow", n); code != 0 {
		t.Error("an allowed port was reported")
	}
	if code, out, _ := try("--ports", n, "--allow", "22", "127.0.0.1"); code != 1 || !strings.Contains(out, "Not on your allowed list") {
		t.Error("a port outside the list was not reported", code, out)
	}
}

func TestSaveAndCompare(t *testing.T) {
	first, stop := serve(t, "a")
	second, _ := serve(t, "b")
	ports, file := fmt.Sprintf("%d,%d", first, second), filepath.Join(t.TempDir(), "r.json")
	if code, _, e := try("127.0.0.1", "--ports", ports, "--save", file); code != 0 {
		t.Fatal(e)
	}
	if code, out, _ := try("127.0.0.1", "--ports", ports, "--compare", file); code != 0 || !strings.Contains(out, "Nothing changed") {
		t.Error(code, out)
	}
	stop()
	if code, out, _ := try("127.0.0.1", "--ports", ports, "--compare", file); code != 0 || !strings.Contains(out, fmt.Sprint("Closed ", first)) {
		t.Error(code, out)
	}
	if code, _, _ := try("localhost", "--ports", ports, "--compare", file); code != 2 {
		t.Error("a result for another host was accepted")
	}
}

func TestNewPortIsReported(t *testing.T) {
	before := Report{Scanned: []int{22, 80}, Open: []Port{{Number: 22}}}
	now := Report{Scanned: []int{22, 80, 443}, Open: []Port{{Number: 22}, {Number: 80}, {Number: 443}}}
	if d := compare(before, now); !reflect.DeepEqual(d.opened, []int{80}) || d.closed != nil {
		t.Fatalf("%+v", d)
	}
}

func TestVerdictDependsOnScope(t *testing.T) {
	redis := Port{Number: 6379}
	for _, c := range []struct {
		scope   string
		network bool
		want    Risk
	}{{"public", false, Danger}, {"private", false, Check}, {"machine", false, Normal}, {"machine", true, Check}} {
		redis.Network = c.network
		if got, _ := verdict(Report{Scope: c.scope}, redis, nil); got != c.want {
			t.Errorf("%+v: got %v", c, got)
		}
	}
}

func TestBannerCannotControlTerminal(t *testing.T) {
	if got := clean("\x1b[2Jhello\x07\nmore"); got != "[2Jhello" {
		t.Fatalf("%q", got)
	}
}

func TestRefusesRangesAndUrls(t *testing.T) {
	for _, host := range []string{"10.0.0.0/8", "https://example.com", "10.0.0.*"} {
		if code, _, _ := try(host); code != 2 {
			t.Errorf("%s was accepted", host)
		}
	}
	if code, _, _ := try("a.test", "b.test"); code != 2 {
		t.Error("two hosts were accepted")
	}
}
