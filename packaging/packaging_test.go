// Package packaging holds the files the tetragon-relay RPMs install
// (step 8a Part C) and tests that read them directly, so a change that
// weakens one fails the build.
package packaging

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/bshlisky/tetragon-relay/internal/config"
	"github.com/bshlisky/tetragon-relay/internal/telemetry"
	tetragonpb "github.com/bshlisky/tetragon-relay/third_party/tetragon/v1.8.0/api/v1/tetragon"
)

// C2: the shipped relay.yaml fails validation until edited, so an
// unconfigured install never connects anywhere.
func TestExampleRelayYAMLFailsValidation(t *testing.T) {
	raw, err := os.ReadFile("rpm/relay.yaml")
	if err != nil {
		t.Fatal(err)
	}
	_, err = config.ParseBytes(raw)
	if !errors.Is(err, config.ErrInvalidHostUUID) {
		t.Fatalf("ParseBytes = %v, want ErrInvalidHostUUID first", err)
	}
	// Every placeholder fails on its own, not just the first one.
	fixed := strings.Replace(string(raw), `"REPLACE-WITH-HOST-UUID"`, `"9b2f1a30-1111-4b2a-8c3d-0123456789ab"`, 1)
	if _, err := config.ParseBytes([]byte(fixed)); !errors.Is(err, config.ErrInvalidControllerEndpoint) {
		t.Fatalf("with a UUID: %v, want ErrInvalidControllerEndpoint", err)
	}
	fixed = strings.Replace(fixed, "REPLACE-CONTROLLER-IP", "10.20.0.10", 1)
	if _, err := config.ParseBytes([]byte(fixed)); !errors.Is(err, config.ErrInvalidCollectorEndpoint) {
		t.Fatalf("with a controller: %v, want ErrInvalidCollectorEndpoint", err)
	}
	fixed = strings.Replace(fixed, "REPLACE-COLLECTOR-IP", "10.20.0.30", 1)
	if _, err := config.ParseBytes([]byte(fixed)); !errors.Is(err, config.ErrInvalidSPIREServer) {
		t.Fatalf("with a collector: %v, want ErrInvalidSPIREServer", err)
	}
	// With every endpoint filled in, it validates: the example's shape is
	// otherwise correct.
	fixed = strings.Replace(fixed, "REPLACE-SPIRE-SERVER-IP", "10.20.0.20", 1)
	if _, err := config.ParseBytes([]byte(fixed)); err != nil {
		t.Fatalf("fully edited example: %v", err)
	}
}

// C3: the baseline self-protection policy observes only, and is not
// relay-managed.
func TestBaselinePolicyIsPostOnly(t *testing.T) {
	raw, err := os.ReadFile("tetragon/tetragon.tp.d/tetragon-relay-self-protection.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Kind     string `yaml:"kind"`
		Metadata struct {
			Name      string `yaml:"name"`
			Namespace string `yaml:"namespace"`
		} `yaml:"metadata"`
		Spec map[string][]struct {
			Selectors []struct {
				MatchActions []struct {
					Action string `yaml:"action"`
				} `yaml:"matchActions"`
			} `yaml:"selectors"`
		} `yaml:"spec"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Kind != "TracingPolicy" || doc.Metadata.Name != "tetragon-relay-self-protection" || doc.Metadata.Namespace != "" {
		t.Fatalf("kind %q name %q namespace %q", doc.Kind, doc.Metadata.Name, doc.Metadata.Namespace)
	}
	n := 0
	for section, hooks := range doc.Spec {
		if section != "kprobes" {
			t.Fatalf("unexpected section %q", section)
		}
		for _, h := range hooks {
			if len(h.Selectors) == 0 {
				t.Fatal("a hook with no selector")
			}
			for _, s := range h.Selectors {
				if len(s.MatchActions) != 1 || s.MatchActions[0].Action != "Post" {
					t.Fatalf("actions %+v, want exactly Post", s.MatchActions)
				}
				n++
			}
		}
	}
	if n != 3 {
		t.Fatalf("%d selectors, want 3", n)
	}
	// Its events are process_kprobe events: security class, which no
	// signed telemetry policy can deny (ADR 0039).
	ev := &tetragonpb.GetEventsResponse{Event: &tetragonpb.GetEventsResponse_ProcessKprobe{ProcessKprobe: &tetragonpb.ProcessKprobe{PolicyName: doc.Metadata.Name}}}
	if class, ok := telemetry.ClassOf(ev); !ok || class != "security" {
		t.Fatalf("class %q ok %t, want security", class, ok)
	}
}

// C3: the Tetragon options the relay owns, one file per option.
func TestTetragonOptions(t *testing.T) {
	want := map[string]string{
		"server-address":                       "unix:///var/run/tetragon/tetragon.sock",
		"health-server-address":                "",
		"metrics-server":                       "",
		"keep-sensors-on-exit":                 "true",
		"release-pinned-bpf":                   "false",
		"enable-process-environment-variables": "false",
	}
	entries, err := os.ReadDir("tetragon/tetragon.conf.d")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(want) {
		t.Fatalf("%d option files, want %d", len(entries), len(want))
	}
	for name, v := range want {
		b, err := os.ReadFile(filepath.Join("tetragon/tetragon.conf.d", name))
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.TrimSpace(string(b)); got != v {
			t.Errorf("%s = %q, want %q", name, got, v)
		}
	}
}

// J1 (ADR 0045): the second drop-in keeps relayd running whenever Tetragon
// is (Upholds=), and shortens Tetragon's restart delay. Nothing else.
func TestTetragonServiceUpholdsDropIn(t *testing.T) {
	b, err := os.ReadFile("tetragon/tetragon.service.d/55-tetragon-relay-upholds.conf")
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l != "" && !strings.HasPrefix(l, "#") {
			lines = append(lines, l)
		}
	}
	want := []string{"[Unit]", "Upholds=tetragon-relay.service", "[Service]", "RestartSec=1"}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("drop-in directives:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
}

// C3: the tetragon.service drop-in points Tetragon at the relay's option
// directory and sets the memory and OOM bounds (H1) and the socket's
// permissions (8.9). It never replaces ExecStart.
func TestTetragonServiceDropIn(t *testing.T) {
	b, err := os.ReadFile("tetragon/tetragon.service.d/50-tetragon-relay.conf")
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l != "" && !strings.HasPrefix(l, "#") {
			lines = append(lines, l)
		}
	}
	want := []string{
		"[Service]",
		"Environment=TETRAGON_CONFIG_DIR=/usr/lib/tetragon-relay/tetragon.conf.d",
		"MemoryHigh=2G",
		"OOMScoreAdjust=-900",
		"ExecStartPre=/usr/bin/rm -f /var/run/tetragon/tetragon.sock",
		"ExecStartPost=/usr/libexec/tetragon-relay/tetragon-socket-perms",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("drop-in directives:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
}
