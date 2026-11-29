package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFindTetragonUnit(t *testing.T) {
	write := func(root, rel, content string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// None.
	if ok, why := findTetragonUnit(t.TempDir()); ok || why == "" {
		t.Fatalf("empty root: %t %q", ok, why)
	}
	// install.sh's path.
	root := t.TempDir()
	write(root, "usr/lib/systemd/system/tetragon.service", "[Service]\n")
	if ok, p := findTetragonUnit(root); !ok || p != "/usr/lib/systemd/system/tetragon.service" {
		t.Fatalf("install.sh path: %t %q", ok, p)
	}
	// A mask in /etc wins over the packaged unit.
	if err := os.MkdirAll(filepath.Join(root, "etc/systemd/system"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", filepath.Join(root, "etc/systemd/system/tetragon.service")); err != nil {
		t.Fatal(err)
	}
	if ok, why := findTetragonUnit(root); ok {
		t.Fatalf("masked unit reported present: %q", why)
	}
	// An empty file is a mask too; a similarly named unit is not it.
	root = t.TempDir()
	write(root, "etc/systemd/system/tetragon.service", "")
	write(root, "usr/lib/systemd/system/tetragon.service", "[Service]\n")
	if ok, _ := findTetragonUnit(root); ok {
		t.Fatal("empty unit reported present")
	}
	root = t.TempDir()
	write(root, "usr/lib/systemd/system/tetragon-agent.service", "[Service]\n")
	if ok, _ := findTetragonUnit(root); ok {
		t.Fatal("a differently named unit counted")
	}
	// A transient unit (systemd-run --unit=tetragon) counts.
	root = t.TempDir()
	write(root, "run/systemd/transient/tetragon.service", "[Service]\n")
	if ok, p := findTetragonUnit(root); !ok || p != "/run/systemd/transient/tetragon.service" {
		t.Fatalf("transient: %t %q", ok, p)
	}
	// A directory of that name is not a unit.
	root = t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc/systemd/system/tetragon.service"), 0o755); err != nil {
		t.Fatal(err)
	}
	if ok, _ := findTetragonUnit(root); ok {
		t.Fatal("a directory counted")
	}
}
