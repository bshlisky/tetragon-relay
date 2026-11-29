// Command tetragon-relay-generator is a systemd generator
// (systemd.generator(7)), installed as
// /usr/lib/systemd/system-generators/tetragon-relay-generator. It derives
// the relay unit's network allow-list from relay.yaml (ADR 0043, step 8a
// B2): it loads /etc/tetragon-relay/relay.yaml with internal/config's own
// Load (the same file checks, parser and validation relayd uses) and
// writes
//
//	<normal-dir>/tetragon-relay.service.d/50-network.conf
//
// with one IPAddressAllow= line per distinct endpoint address (/32 or
// /128). The packaged unit keeps IPAddressDeny=any and has no
// IPAddressAllow= of its own.
//
// Fail closed: if the config is missing or invalid, nothing is written,
// so relayd can reach no address at all; the reason goes to /dev/kmsg
// (generators run before the journal). Generator rules: no network, no
// writes outside the directory systemd passes, fast, and exit 0 always
// (a generator never fails the boot).
package main

import (
	"io"
	"os"

	"github.com/bshlisky/tetragon-relay/internal/config"
)

const configPath = "/etc/tetragon-relay/relay.yaml"

func main() {
	kmsg, err := os.OpenFile("/dev/kmsg", os.O_WRONLY, 0)
	var log io.Writer = os.Stderr
	if err == nil {
		log = kmsg
		defer func() { _ = kmsg.Close() }()
	}
	run(os.Args[1:], configPath, func(p string) (*config.Config, error) { return config.Load(p) }, log)
	os.Exit(0)
}
