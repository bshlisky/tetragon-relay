package main

import (
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/bshlisky/tetragon-relay/internal/hostprobe"
)

// Step-08a-decisions.md J4: the relay's options directory is read last
// (ADR 0044), but a flag or a TETRAGON_* variable still beats it, so
// relay-probe checks the effective result on the running Tetragon:
//
//   - its TCP listeners, from /proc/net/tcp and tcp6 (state LISTEN),
//     matched to Tetragon's socket inodes (/proc/<pid>/fd);
//   - every listener must be on a loopback address and be the health or
//     metrics server, as their effective options say. Anything else (the
//     gRPC server on TCP, gops, a server on a routable address) means
//     Tetragon is exposed;
//   - the effective server-address must be a unix socket (or empty).
//
// The option values follow Tetragon's precedence (v1.8.0, ADR 0044):
// flag, then TETRAGON_* environment variable, then files, the later file
// winning: /usr/lib/tetragon/tetragon.conf.d, /usr/local/lib/tetragon/
// tetragon.conf.d, /etc/tetragon/tetragon.yaml, /etc/tetragon/
// tetragon.conf.d, then --config-dir (or TETRAGON_CONFIG_DIR); else the
// default (pkg/option/flags.go).

// Option names and v1.8.0 defaults (pkg/option/flags.go:562-565, 648).
const (
	optServerAddress = "server-address"
	optHealthServer  = "health-server-address"
	optMetricsServer = "metrics-server"
)

var optionDefaults = map[string]string{
	optServerAddress: "localhost:54321",
	optHealthServer:  ":6789",
	optMetricsServer: "",
}

// optionFile is one configuration source file, in Tetragon's read order.
type optionFile struct {
	Path    string
	Content string
}

// tcpListener is one listening TCP socket.
type tcpListener struct {
	Addr  netip.Addr
	Port  uint16
	Inode uint64
}

func (l tcpListener) String() string {
	return netip.AddrPortFrom(l.Addr, l.Port).String()
}

// envName is the TETRAGON_* variable for an option (viper's prefix
// "tetragon", "-" replaced by "_", upper case).
func envName(opt string) string {
	return "TETRAGON_" + strings.ToUpper(strings.ReplaceAll(opt, "-", "_"))
}

// effectiveOption resolves one string option. files is in read order.
func effectiveOption(args, environ []string, files []optionFile, opt string) (value, source string) {
	for i, a := range args {
		if v, ok := strings.CutPrefix(a, "--"+opt+"="); ok {
			value, source = v, "flag"
		} else if a == "--"+opt && i+1 < len(args) {
			value, source = args[i+1], "flag"
		}
	}
	if source != "" {
		return value, source
	}
	for _, kv := range environ {
		if v, ok := strings.CutPrefix(kv, envName(opt)+"="); ok {
			return v, "env"
		}
	}
	for _, f := range files {
		if v, ok := optionFileValue(f.Path, f.Content, opt); ok {
			value, source = v, "file:"+f.Path
		}
	}
	if source != "" {
		return value, source
	}
	return optionDefaults[opt], "default"
}

// optionFileValue reads opt from a conf.d file named after it, or from a
// YAML file's "opt: value" line.
func optionFileValue(path, content, opt string) (string, bool) {
	if strings.HasSuffix(path, "/"+opt) {
		return strings.TrimSpace(content), true
	}
	if strings.HasSuffix(path, ".yaml") || strings.HasSuffix(path, ".yml") {
		for _, line := range strings.Split(content, "\n") {
			line = strings.TrimSpace(line)
			if v, ok := strings.CutPrefix(line, opt+":"); ok {
				v = strings.TrimSpace(v)
				if i := strings.Index(v, " #"); i >= 0 {
					v = strings.TrimSpace(v[:i])
				}
				return strings.Trim(v, `"'`), true
			}
		}
	}
	return "", false
}

// configDirFromEnv returns TETRAGON_CONFIG_DIR, if set.
func configDirFromEnv(environ []string) string {
	for _, kv := range environ {
		if v, ok := strings.CutPrefix(kv, envName("config-dir")+"="); ok {
			return v
		}
	}
	return ""
}

// loopbackAddrPort parses a server address and reports its port and
// whether it binds only loopback. ":6789" and "0.0.0.0:6789" bind every
// interface. "localhost" counts as loopback (Go's net.Listen resolves it
// to loopback addresses).
func loopbackAddrPort(v string) (port uint16, loopback, ok bool) {
	host, p, err := net.SplitHostPort(v)
	if err != nil {
		return 0, false, false
	}
	n, err := strconv.ParseUint(p, 10, 16)
	if err != nil {
		return 0, false, false
	}
	if host == "localhost" {
		return uint16(n), true, true
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return uint16(n), false, true
	}
	return uint16(n), a.IsLoopback(), true
}

// tetragonOptions is the effective value and source of each option this
// check needs.
type tetragonOptions struct {
	Server, Health, Metrics          string
	ServerSrc, HealthSrc, MetricsSrc string
}

// decideExposure implements J4's rule. listeners are Tetragon's own.
func decideExposure(opts tetragonOptions, listeners []tcpListener) (exposed, detail string) {
	var reasons []string
	if opts.Server != "" && !strings.HasPrefix(opts.Server, "unix://") {
		reasons = append(reasons, fmt.Sprintf("gRPC server-address %q (%s) is not a unix socket", opts.Server, opts.ServerSrc))
	}
	allowed := map[uint16]bool{}
	for _, o := range []struct{ name, v, src string }{
		{optHealthServer, opts.Health, opts.HealthSrc},
		{optMetricsServer, opts.Metrics, opts.MetricsSrc},
	} {
		if o.v == "" {
			continue
		}
		port, lo, ok := loopbackAddrPort(o.v)
		switch {
		case !ok:
			reasons = append(reasons, fmt.Sprintf("%s %q (%s) is not host:port", o.name, o.v, o.src))
		case !lo:
			reasons = append(reasons, fmt.Sprintf("%s %q (%s) is not loopback-only", o.name, o.v, o.src))
		default:
			allowed[port] = true
		}
	}
	for _, l := range listeners {
		_, isHealthOrMetrics := allowed[l.Port]
		switch {
		case !l.Addr.IsLoopback():
			reasons = append(reasons, "TCP listener "+l.String()+" is not on loopback")
		case !isHealthOrMetrics:
			reasons = append(reasons, "TCP listener "+l.String()+" is neither the health nor the metrics server (gRPC or another server on TCP)")
		}
	}
	if len(reasons) == 0 {
		return hostprobe.ExposedNo, ""
	}
	sort.Strings(reasons)
	return hostprobe.ExposedYes, strings.Join(reasons, "; ")
}

// parseProcNetTCP returns the LISTEN sockets of /proc/net/tcp or tcp6.
func parseProcNetTCP(content string, v6 bool) ([]tcpListener, error) {
	var out []tcpListener
	lines := strings.Split(content, "\n")
	for _, line := range lines[1:] {
		f := strings.Fields(line)
		if len(f) < 10 {
			continue
		}
		if f[3] != "0A" { // TCP_LISTEN
			continue
		}
		addrHex, portHex, ok := strings.Cut(f[1], ":")
		if !ok {
			return nil, fmt.Errorf("malformed local address %q", f[1])
		}
		port, err := strconv.ParseUint(portHex, 16, 16)
		if err != nil {
			return nil, fmt.Errorf("malformed port %q", portHex)
		}
		addr, err := procNetAddr(addrHex, v6)
		if err != nil {
			return nil, err
		}
		inode, err := strconv.ParseUint(f[9], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("malformed inode %q", f[9])
		}
		out = append(out, tcpListener{Addr: addr, Port: uint16(port), Inode: inode})
	}
	return out, nil
}

// procNetAddr decodes the kernel's hex address: each 32-bit word in host
// (little-endian on x86_64 and aarch64) order.
func procNetAddr(h string, v6 bool) (netip.Addr, error) {
	b, err := hex.DecodeString(h)
	if err != nil || (v6 && len(b) != 16) || (!v6 && len(b) != 4) {
		return netip.Addr{}, fmt.Errorf("malformed address %q", h)
	}
	for i := 0; i+4 <= len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	a, _ := netip.AddrFromSlice(b)
	return a.Unmap(), nil
}
