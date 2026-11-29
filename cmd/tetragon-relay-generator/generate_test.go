package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bshlisky/tetragon-relay/internal/config"
)

const baseYAML = `
host:
  uuid: "9b2f1a30-1111-4b2a-8c3d-0123456789ab"
  allowed_scopes: ["prod-db"]
controller:
  endpoints: ["10.20.0.11:8443", "10.20.0.10:8443", "[fd00:20::10]:8443"]
  spiffe_id: "spiffe://mgmt.example.internal/mgmt/controller"
collector:
  endpoints: ["10.20.0.30:4317", "10.20.0.10:4317"]
  spiffe_id: "spiffe://mgmt.example.internal/mgmt/collector"
identity:
  trust_domain: "mgmt.example.internal"
  trust_bundle: "/etc/tetragon-relay/trust/spire-bundle.pem"
  spire_server: "10.20.0.20:8081"
tetragon:
  socket: "unix:///var/run/tetragon/tetragon.sock"
  persist_dir: "/etc/tetragon/tetragon.tp.d/relay"
`

func loader(y string) func(string) (*config.Config, error) {
	return func(string) (*config.Config, error) { return config.ParseBytes([]byte(y)) }
}

func TestGenerator_WritesOneLinePerAddress(t *testing.T) {
	dir := t.TempDir()
	var log bytes.Buffer
	if !run([]string{dir, dir + "/early", dir + "/late"}, "/etc/tetragon-relay/relay.yaml", loader(baseYAML), &log) {
		t.Fatalf("run failed: %s", log.String())
	}
	got, err := os.ReadFile(filepath.Join(dir, "tetragon-relay.service.d", "50-network.conf"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"[Service]",
		"IPAddressAllow=10.20.0.10/32",
		"IPAddressAllow=10.20.0.11/32",
		"IPAddressAllow=10.20.0.20/32",
		"IPAddressAllow=10.20.0.30/32",
		"IPAddressAllow=fd00:20::10/128",
	}
	var lines []string
	for _, l := range strings.Split(strings.TrimSpace(string(got)), "\n") {
		if !strings.HasPrefix(l, "#") {
			lines = append(lines, l)
		}
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("drop-in:\n%s\nwant:\n%s", got, strings.Join(want, "\n"))
	}
	if strings.Contains(string(got), "IPAddressDeny") {
		t.Fatal("the drop-in must not touch IPAddressDeny")
	}
	fi, _ := os.Stat(filepath.Join(dir, "tetragon-relay.service.d", "50-network.conf"))
	if fi.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	// No temporary file left behind.
	entries, _ := os.ReadDir(filepath.Join(dir, "tetragon-relay.service.d"))
	if len(entries) != 1 {
		t.Fatalf("entries %v", entries)
	}
	if log.Len() != 0 {
		t.Fatalf("unexpected log: %s", log.String())
	}
}

// Fail closed: a missing or invalid config writes nothing and logs why.
func TestGenerator_FailClosed(t *testing.T) {
	cases := map[string]func(string) (*config.Config, error){
		"missing":     func(string) (*config.Config, error) { return nil, config.ErrConfigNotFound },
		"host name":   loader(strings.Replace(baseYAML, `"10.20.0.30:4317"`, `"collector.example.internal:4317"`, 1)),
		"garbage":     loader("::: not yaml"),
		"placeholder": loader(strings.Replace(baseYAML, `"10.20.0.30:4317"`, `"COLLECTOR_IP:4317"`, 1)),
	}
	for name, load := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			var log bytes.Buffer
			if run([]string{dir, dir, dir}, "/etc/tetragon-relay/relay.yaml", load, &log) {
				t.Fatal("run reported success")
			}
			entries, _ := os.ReadDir(dir)
			if len(entries) != 0 {
				t.Fatalf("wrote %v", entries)
			}
			if !strings.HasPrefix(log.String(), "<3>tetragon-relay-generator: ") || !strings.Contains(log.String(), "can reach no address") {
				t.Fatalf("log %q", log.String())
			}
		})
	}
}

func TestGenerator_BadArguments(t *testing.T) {
	for _, args := range [][]string{nil, {""}, {"relative/dir"}} {
		var log bytes.Buffer
		if run(args, "/x", loader(baseYAML), &log) {
			t.Fatalf("%q: run reported success", args)
		}
		if !strings.Contains(log.String(), "wrote nothing") {
			t.Fatalf("log %q", log.String())
		}
	}
}

// An unwritable output directory is logged, never a crash.
func TestGenerator_UnwritableDir(t *testing.T) {
	dir := t.TempDir()
	// A regular file where the drop-in directory should go.
	if err := os.WriteFile(filepath.Join(dir, "tetragon-relay.service.d"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	if run([]string{dir}, "/x", loader(baseYAML), &log) {
		t.Fatal("run reported success")
	}
	if !strings.Contains(log.String(), "wrote nothing") {
		t.Fatalf("log %q", log.String())
	}
}

func TestLogf_OneLine(t *testing.T) {
	var b bytes.Buffer
	logf(&b, "a\nb %v", errors.New("c"))
	if b.String() != "<3>tetragon-relay-generator: a b c\n" {
		t.Fatalf("%q", b.String())
	}
}
