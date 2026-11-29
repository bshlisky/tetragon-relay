package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// tetragonUnitDirs are systemd's system unit directories, highest
// precedence first (systemd.unit(5), "System Unit Search Path"). The
// pinned v1.8.0 tarball's install.sh installs
// /usr/lib/systemd/system/tetragon.service.
var tetragonUnitDirs = []string{
	"etc/systemd/system.control",
	"run/systemd/system.control",
	"run/systemd/transient",
	"etc/systemd/system",
	"run/systemd/system",
	"usr/local/lib/systemd/system",
	"usr/lib/systemd/system",
}

// findTetragonUnit reports whether a unit file named exactly
// tetragon.service exists under root (step 8a C4). The first directory
// that has one decides, as in systemd: a mask there (an empty file or a
// link to /dev/null) means absent. The second result is the path found,
// or why none was.
func findTetragonUnit(root string) (bool, string) {
	for _, d := range tetragonUnitDirs {
		p := filepath.Join(root, d, "tetragon.service")
		fi, err := os.Lstat(p)
		if err != nil {
			continue
		}
		shown := "/" + strings.TrimPrefix(filepath.Join(d, "tetragon.service"), "/")
		if fi.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(p)
			if err != nil {
				return false, fmt.Sprintf("%s: unreadable link: %v", shown, err)
			}
			if target == "/dev/null" {
				return false, shown + " is masked"
			}
			fi, err = os.Stat(p)
			if err != nil {
				return false, fmt.Sprintf("%s -> %s: %v", shown, target, err)
			}
		}
		if !fi.Mode().IsRegular() {
			return false, shown + " is not a regular file"
		}
		if fi.Size() == 0 {
			return false, shown + " is empty (masked)"
		}
		return true, shown
	}
	return false, "no tetragon.service in any systemd unit directory"
}
