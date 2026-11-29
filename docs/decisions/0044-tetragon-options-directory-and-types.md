# ADR 0044: The relay's Tetragon options live in their own directory, and the relay's SELinux module names Tetragon's domain

## Status

Accepted (docs/reviews/step-08a-decisions.md J4, with two conditions, both implemented in
step 8a session 2; see "Conditions" below). Deviates from docs/prompts/step-08a.md C3
("entries in /etc/tetragon/tetragon.conf.d/") and makes architecture 8.8's `tetragon_t` and
`tetragon_var_run_t` concrete.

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

## Conditions (J4)

1. **Our values silently override an admin's edit in `/etc/tetragon/tetragon.conf.d`, so
   relay-probe checks the effective result.** relay-probe finds the running Tetragon, lists
   its listening TCP sockets (`/proc/net/tcp` and `tcp6`, state LISTEN, matched to the
   socket inodes in `/proc/<pid>/fd`), and resolves `server-address`,
   `health-server-address` and `metrics-server` with Tetragon's precedence (flag,
   `TETRAGON_*` variable, then the files in read order, then the v1.8.0 defaults
   `localhost:54321`, `:6789` and empty). The host fact `tetragon_exposed` is `yes` when
   the gRPC address isn't a unix socket, a health or metrics address isn't loopback, or a
   listener isn't a loopback health or metrics server (gRPC on TCP, gops, anything else).
   `tetragon_tcp_listeners` lists what was found. relayd raises `Alert{TETRAGON_EXPOSED}`
   (new kind 13, high severity) once per connection, and doesn't refuse enforcement.
   Environment collection was already reported (`tetragon_env_collection`). install.md
   documents the override. Verified on the real v1.8.0 binary: the packaging host test
   (V4b) reports `no` for the shipped configuration and `yes` for a site drop-in with
   `TETRAGON_HEALTH_SERVER_ADDRESS=0.0.0.0:6789`; e3 S3 reports `no` with a loopback
   metrics server.
2. **If the system policy already defines `tetragon_t` or the socket type, installing the
   module fails loudly.** The rpm-install job installs a stand-in module declaring
   `tetragon_t`, then the packages. `semodule` refuses ours with a re-declaration error,
   and `%post selinux` checks that `tetragon_relay` is installed and, if it isn't, prints
   an error naming the cause and exits 1. install.md says what to do.
