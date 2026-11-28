package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCgroupV2Path(t *testing.T) {
	p, err := cgroupV2Path([]byte("12:cpu:/x\n0::/system.slice/tetragon-relay.service\n"))
	if err != nil || p != "/system.slice/tetragon-relay.service" {
		t.Fatalf("p=%q err=%v", p, err)
	}
	if _, err := cgroupV2Path([]byte("12:cpu:/x\n")); err == nil {
		t.Fatal("accepted a v1-only file")
	}
	if p, err := cgroupV2Path([]byte("0::/../../etc\n")); err != nil || p != "/etc" {
		t.Fatalf("p=%q err=%v", p, err)
	}
}

func TestParseCPUStat(t *testing.T) {
	u, th, err := parseCPUStat([]byte("usage_usec 123\nuser_usec 100\nnr_periods 9\nnr_throttled 4\nthrottled_usec 77\nbad line here\nx y\n"))
	if err != nil || u != 123 || th != 4 {
		t.Fatalf("u=%d th=%d err=%v", u, th, err)
	}
	if _, _, err := parseCPUStat([]byte("usage_usec 1\n")); err == nil {
		t.Fatal("accepted a cpu.stat without nr_throttled")
	}
}

func TestReadMemory(t *testing.T) {
	dir := t.TempDir()
	write := func(name, v string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := readMemory(dir); err == nil {
		t.Fatal("no memory.current, no error")
	}
	write("memory.current", "1234567\n")
	if c, h, err := readMemory(dir); err != nil || c != 1234567 || h != 0 {
		t.Fatalf("no memory.high: %d %d %v", c, h, err)
	}
	write("memory.high", "max\n")
	if c, h, err := readMemory(dir); err != nil || c != 1234567 || h != 0 {
		t.Fatalf("max: %d %d %v", c, h, err)
	}
	write("memory.high", "2147483648\n")
	if c, h, err := readMemory(dir); err != nil || h != 2147483648 || c != 1234567 {
		t.Fatalf("2G: %d %d %v", c, h, err)
	}
	write("memory.high", "x")
	if _, _, err := readMemory(dir); err == nil {
		t.Fatal("bad memory.high accepted")
	}
	write("memory.current", "x")
	if _, _, err := readMemory(dir); err == nil {
		t.Fatal("bad memory.current accepted")
	}
	if r := tetragonMemory("system.slice/tetragon.service"); r == nil {
		t.Fatal("nil reader")
	}
}
