# ADR 0044: The relay's Tetragon options live in their own directory, and the relay's SELinux module names Tetragon's domain

## Status

Proposed (step 8a, Parts C3 and D1). Deviates from docs/prompts/step-08a.md C3 ("entries
in /etc/tetragon/tetragon.conf.d/") and makes architecture 8.8's `tetragon_t` and
`tetragon_var_run_t` concrete. For the architect's decision (report section 9).

## Context

**Options.** Tetragon v1.8.0 reads one file per option from each configuration
directory, and the file's name is the option's name (v1.8.0 `pkg/option/config.go`
`ReadDirConfig`: `m[f.Name()] = content`). It reads, in order, later overriding earlier
(`cmd/tetragon/conf.go` `readConfigSettings`):

1. `/usr/lib/tetragon/tetragon.conf.d/`, `/usr/local/lib/tetragon/tetragon.conf.d/`;
2. `/etc/tetragon/tetragon.yaml`;
3. `/etc/tetragon/tetragon.conf.d/`;
4. the directory `--config-dir` names (also settable as `TETRAGON_CONFIG_DIR`: viper's
   environment prefix `tetragon`, `-` replaced by `_`).

Flags and `TETRAGON_*` variables beat every file (viper's precedence).

The pinned tarball's `install.sh` copies its stock option files into
`/etc/tetragon/tetragon.conf.d/` with `cp -n`: among them `server-address` and
`metrics-server`, the very options the relay must set. A file the relay ships at
`/etc/tetragon/tetragon.conf.d/server-address` would therefore either overwrite
install.sh's copy (editing Tetragon's files, which C3 forbids) or be overwritten by it.
Worse, removing the relay package would delete `server-address`, and Tetragon would fall
back to its default, TCP `localhost:54321`, reachable by every local user.

**Types.** relayd's dial check (internal/tetra, since step 3a) requires the socket's label
to be `tetragon_var_run_t` and the peer's SO_PEERSEC type to be `tetragon_t`. Tetragon
ships no SELinux policy. On RHEL 9 targeted, a daemon at `/usr/local/bin/tetragon` runs
as `unconfined_service_t` and its socket is `var_run_t`, so neither type exists unless a
module defines it.

## Decision

1. The relay's Tetragon options are files in
   `/usr/lib/tetragon-relay/tetragon.conf.d/` (package-owned, read-only `/usr`, checked by
   `rpm -V`), and the package's `tetragon.service` drop-in sets
   `Environment=TETRAGON_CONFIG_DIR=/usr/lib/tetragon-relay/tetragon.conf.d`. Tetragon
   reads that directory last, so its values win over install.sh's copies and over any
   `/etc/tetragon` file, without touching either. The options: `server-address`
   (the unix socket), `health-server-address` (empty: off), `metrics-server` (empty: off),
   `keep-sensors-on-exit` (true), `release-pinned-bpf` (false; with it on, a restart
   removes the old instance's pins before the new one loads its policies, which defeats
   keep-sensors-on-exit: v1.8.0 `cmd/tetragon/main.go` warns about the combination), and
   `enable-process-environment-variables` (false, written explicitly so a stray
   `/etc/tetragon` file can't turn it on).
2. Uninstalling removes the drop-in and the directory; Tetragon then runs on
   install.sh's own files again, which keep the unix socket.
3. The `tetragon_relay` SELinux module defines `tetragon_t` (an unconfined domain:
   `unconfined_domain(tetragon_t)`), `tetragon_exec_t` for `/usr/local/bin/tetragon`, and
   `tetragon_var_run_t` for `/run/tetragon` with a file transition for what `tetragon_t`
   creates there. The module names Tetragon; it does not confine it. Confining Tetragon
   is out of scope (it needs bpf, sys_admin and much more).

## Consequences

- An administrator can still override a relay option with a flag or a `TETRAGON_*`
  variable in their own drop-in. relay-probe reports the environment-collection setting it
  finds (`Hello.tetragon_env_collection`). The packaging workflow's host test checks the
  effective values on a real host: no TCP listener, keep-sensors-on-exit in effect.
- Our audit rules watch `/usr/lib/tetragon-relay/` as well as `/etc/tetragon*`.
- The relay package changes Tetragon's SELinux domain from `unconfined_service_t` to
  `tetragon_t`. Both are unconfined, so Tetragon's behaviour doesn't change, but a site
  policy that refers to `unconfined_service_t` for Tetragon would need updating. The
  binary predates the module, so install.md and docs/lab.md say to `restorecon` it.
- If Tetragon is ever installed elsewhere than `/usr/local/bin/tetragon`, the file
  context must follow (and relay-probe's `--tetragon-binary`).
