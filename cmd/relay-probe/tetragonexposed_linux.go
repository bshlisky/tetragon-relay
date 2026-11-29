//go:build linux

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/bshlisky/tetragon-relay/internal/hostprobe"
)

// readTetragonExposure finds the running Tetragon as
// readTetragonEnvCollection does, and returns its TCP listeners and J4's
// verdict (tetragonexposed.go).
func readTetragonExposure(tetragonBinaryPath string) (listeners []string, exposed, detail string) {
	want, err := filepath.EvalSymlinks(tetragonBinaryPath)
	if err != nil {
		want = tetragonBinaryPath
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, hostprobe.ExposedUnknown, "cannot read /proc: " + err.Error()
	}
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		dir := "/proc/" + e.Name()
		if exe, err := os.Readlink(dir + "/exe"); err != nil || exe != want {
			continue
		}
		return tetragonExposureOf(dir)
	}
	return nil, hostprobe.ExposedUnknown, "no running process with exe " + want
}

func tetragonExposureOf(dir string) (listeners []string, exposed, detail string) {
	cmdline, err := os.ReadFile(dir + "/cmdline") //nolint:gosec // G304: /proc/<pid>
	if err != nil {
		return nil, hostprobe.ExposedUnknown, "cannot read Tetragon's command line: " + err.Error()
	}
	environ, err := os.ReadFile(dir + "/environ") //nolint:gosec // G304: /proc/<pid>
	if err != nil {
		return nil, hostprobe.ExposedUnknown, "cannot read Tetragon's environment: " + err.Error()
	}
	args := splitNUL(cmdline)
	if len(args) > 0 {
		args = args[1:]
	}
	env := splitNUL(environ)

	inodes, err := socketInodes(dir + "/fd")
	if err != nil {
		return nil, hostprobe.ExposedUnknown, err.Error()
	}
	var own []tcpListener
	for _, f := range []struct {
		path string
		v6   bool
	}{{"/proc/net/tcp", false}, {"/proc/net/tcp6", true}} {
		b, err := os.ReadFile(f.path)
		if err != nil {
			if os.IsNotExist(err) && f.v6 {
				continue // IPv6 disabled
			}
			return nil, hostprobe.ExposedUnknown, "cannot read " + f.path + ": " + err.Error()
		}
		ls, err := parseProcNetTCP(string(b), f.v6)
		if err != nil {
			return nil, hostprobe.ExposedUnknown, f.path + ": " + err.Error()
		}
		for _, l := range ls {
			if inodes[l.Inode] {
				own = append(own, l)
			}
		}
	}
	for _, l := range own {
		listeners = append(listeners, l.String())
	}

	var files []optionFile
	add := func(d string) {
		for _, opt := range []string{optServerAddress, optHealthServer, optMetricsServer} {
			p := filepath.Join(d, opt)
			if b, err := os.ReadFile(p); err == nil { //nolint:gosec // G304: Tetragon's own config paths
				files = append(files, optionFile{Path: p, Content: string(b)})
			}
		}
	}
	add(tetragonConfigDirs[0])
	add(tetragonConfigDirs[1])
	if b, err := os.ReadFile(tetragonYAML); err == nil {
		files = append(files, optionFile{Path: tetragonYAML, Content: string(b)})
	}
	add(tetragonConfigDirs[2])
	if d := configDirFromArgs(args); d != "" {
		add(d)
	} else if d := configDirFromEnv(env); d != "" {
		add(d)
	}
	var o tetragonOptions
	o.Server, o.ServerSrc = effectiveOption(args, env, files, optServerAddress)
	o.Health, o.HealthSrc = effectiveOption(args, env, files, optHealthServer)
	o.Metrics, o.MetricsSrc = effectiveOption(args, env, files, optMetricsServer)
	exposed, detail = decideExposure(o, own)
	return listeners, exposed, detail
}

// socketInodes returns the inodes of every socket open in fdDir
// ("socket:[<inode>]" links).
func socketInodes(fdDir string) (map[uint64]bool, error) {
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		return nil, fmt.Errorf("cannot read Tetragon's file descriptors: %w", err)
	}
	out := make(map[uint64]bool)
	for _, e := range entries {
		l, err := os.Readlink(filepath.Join(fdDir, e.Name()))
		if err != nil {
			continue // closed meanwhile
		}
		if v, ok := strings.CutPrefix(l, "socket:["); ok {
			if n, err := strconv.ParseUint(strings.TrimSuffix(v, "]"), 10, 64); err == nil {
				out[n] = true
			}
		}
	}
	return out, nil
}
