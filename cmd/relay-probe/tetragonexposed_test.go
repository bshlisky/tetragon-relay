package main

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/bshlisky/tetragon-relay/internal/hostprobe"
)

// The shipped configuration (packaging/tetragon/tetragon.conf.d, read
// last through TETRAGON_CONFIG_DIR) over install.sh's /etc files.
func shippedFiles() []optionFile {
	return []optionFile{
		{"/etc/tetragon/tetragon.conf.d/server-address", "unix:///var/run/tetragon/tetragon.sock\n"},
		{"/etc/tetragon/tetragon.conf.d/metrics-server", ""},
		{"/usr/lib/tetragon-relay/tetragon.conf.d/server-address", "unix:///var/run/tetragon/tetragon.sock\n"},
		{"/usr/lib/tetragon-relay/tetragon.conf.d/health-server-address", ""},
		{"/usr/lib/tetragon-relay/tetragon.conf.d/metrics-server", ""},
	}
}

func opts(args, env []string, files []optionFile) tetragonOptions {
	var o tetragonOptions
	o.Server, o.ServerSrc = effectiveOption(args, env, files, optServerAddress)
	o.Health, o.HealthSrc = effectiveOption(args, env, files, optHealthServer)
	o.Metrics, o.MetricsSrc = effectiveOption(args, env, files, optMetricsServer)
	return o
}

func lis(s string) tcpListener {
	ap := netip.MustParseAddrPort(s)
	return tcpListener{Addr: ap.Addr(), Port: ap.Port()}
}

func TestEffectiveOption_Precedence(t *testing.T) {
	files := shippedFiles()
	if v, src := effectiveOption(nil, nil, files, optHealthServer); v != "" || src != "file:/usr/lib/tetragon-relay/tetragon.conf.d/health-server-address" {
		t.Fatalf("health from the relay's directory: %q %s", v, src)
	}
	if v, src := effectiveOption(nil, nil, nil, optHealthServer); v != ":6789" || src != "default" {
		t.Fatalf("default: %q %s", v, src)
	}
	// An admin's environment variable beats every file (viper).
	env := []string{"TETRAGON_HEALTH_SERVER_ADDRESS=0.0.0.0:6789"}
	if v, src := effectiveOption(nil, env, files, optHealthServer); v != "0.0.0.0:6789" || src != "env" {
		t.Fatalf("env over files: %q %s", v, src)
	}
	// A flag beats the environment; both spellings; the last flag wins.
	args := []string{"--server-address", "localhost:54321", "--server-address=127.0.0.1:1"}
	if v, src := effectiveOption(args, []string{"TETRAGON_SERVER_ADDRESS=unix:///x"}, files, optServerAddress); v != "127.0.0.1:1" || src != "flag" {
		t.Fatalf("flag: %q %s", v, src)
	}
	// tetragon.yaml line.
	y := []optionFile{{"/etc/tetragon/tetragon.yaml", "metrics-server: \"127.0.0.1:2112\" # local\n"}}
	if v, _ := effectiveOption(nil, nil, y, optMetricsServer); v != "127.0.0.1:2112" {
		t.Fatalf("yaml: %q", v)
	}
}

func TestDecideExposure(t *testing.T) {
	for _, tc := range []struct {
		name      string
		args, env []string
		files     []optionFile
		listeners []tcpListener
		want      string
		detail    string
	}{
		{name: "shipped: no listener", files: shippedFiles(), want: hostprobe.ExposedNo},
		{name: "loopback metrics, its own listener", args: []string{"--metrics-server", "127.0.0.1:2112"}, files: shippedFiles(),
			listeners: []tcpListener{lis("127.0.0.1:2112")}, want: hostprobe.ExposedNo},
		{name: "localhost metrics on ::1", args: []string{"--metrics-server=localhost:2112"}, files: shippedFiles(),
			listeners: []tcpListener{lis("[::1]:2112")}, want: hostprobe.ExposedNo},
		{name: "health on every interface (default)", files: nil, args: []string{"--server-address=unix:///s"},
			listeners: []tcpListener{lis("0.0.0.0:6789")}, want: hostprobe.ExposedYes, detail: "health-server-address \":6789\" (default) is not loopback-only"},
		{name: "env override of the relay's health setting", env: []string{"TETRAGON_HEALTH_SERVER_ADDRESS=0.0.0.0:6789"}, files: shippedFiles(),
			listeners: []tcpListener{lis("0.0.0.0:6789")}, want: hostprobe.ExposedYes, detail: "TCP listener 0.0.0.0:6789 is not on loopback"},
		{name: "gRPC on loopback TCP", args: []string{"--server-address", "localhost:54321"}, files: shippedFiles(),
			listeners: []tcpListener{lis("127.0.0.1:54321")}, want: hostprobe.ExposedYes, detail: "gRPC server-address \"localhost:54321\" (flag) is not a unix socket"},
		{name: "unexplained loopback listener (gops)", files: shippedFiles(),
			listeners: []tcpListener{lis("127.0.0.1:8118")}, want: hostprobe.ExposedYes, detail: "neither the health nor the metrics server"},
		{name: "metrics address unparsable", args: []string{"--metrics-server=2112"}, files: shippedFiles(),
			want: hostprobe.ExposedYes, detail: "is not host:port"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, detail := decideExposure(opts(tc.args, tc.env, tc.files), tc.listeners)
			if got != tc.want || !strings.Contains(detail, tc.detail) {
				t.Fatalf("decideExposure = %q, %q; want %q containing %q", got, detail, tc.want, tc.detail)
			}
		})
	}
}

// /proc/net/tcp and tcp6 lines as the kernel prints them (x86_64).
func TestParseProcNetTCP(t *testing.T) {
	v4 := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0840 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 31337 1 0000000000000000 100 0 0 10 0
   1: 00000000:1A85 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4242 1 0000000000000000 100 0 0 10 0
   2: 0100007F:0840 0100007F:D2B4 01 00000000:00000000 00:00000000 00000000     0        0 999 1 0000000000000000 20 4 30 10 -1
`
	ls, err := parseProcNetTCP(v4, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(ls) != 2 || ls[0].String() != "127.0.0.1:2112" || ls[0].Inode != 31337 || ls[1].String() != "0.0.0.0:6789" {
		t.Fatalf("v4 = %v", ls)
	}
	v6 := `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:0840 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 555 1 0000000000000000 100 0 0 10 0
   1: 0000000000000000FFFF00000100007F:1A85 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 556 1 0000000000000000 100 0 0 10 0
`
	ls, err = parseProcNetTCP(v6, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(ls) != 2 || ls[0].String() != "[::1]:2112" || ls[1].String() != "127.0.0.1:6789" {
		t.Fatalf("v6 = %v", ls)
	}
	if _, err := parseProcNetTCP("h\n 0: zz:0840 0:0 0A a b c d e 1\n", false); err == nil {
		t.Fatal("malformed address accepted")
	}
}
