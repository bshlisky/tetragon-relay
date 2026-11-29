# ADR 0043: Endpoints in relay.yaml are IP literals, and the network allow-list derives from them

## Status

Accepted (docs/reviews/step-08a-decisions.md: session 1, which delivered it, is
accepted, and the definition of done for 8a lists this ADR as Accepted). Step 8a, Part B1
of docs/prompts/step-08a.md. Amends architecture 8.6 (the
`controller.endpoints`, `collector.endpoints` and `identity.spire_server` examples were
already IP literals; this makes it a rule) and 8.7 (`IPAddressAllow=` is generated, not
hard-coded).

## Context

The relay unit had `IPAddressAllow=10.20.0.0/24`, a hand-written copy of the management
network. That copy can drift from relay.yaml in two ways:

- it is wider than the endpoints relayd actually uses (a /24 against three hosts);
- a site whose management core is not 10.20.0.0/24 has to edit the packaged unit, or
  relayd can't reach anything.

If relay.yaml could name hosts, the allow-list could not be derived from it: a name
resolves at run time, to addresses the allow-list doesn't know. relayd would also gain a
DNS dependency, which is an extra trust input (a resolver an attacker on the management
network could answer) and an extra failure mode (no DNS, no control plane).

## Decision

1. `internal/config` accepts an endpoint only as an IP literal and a numeric port:
   `a.b.c.d:port` or `[v6]:port` (`netip.ParseAddrPort`). IPv4 and IPv6 are both
   accepted. This applies to `controller.endpoints`, `collector.endpoints` and
   `identity.spire_server` (optional; checked when set).
2. Also refused, because no single /32 or /128 allow line can express them, or they name
   no one host: a zone (`[fe80::1%eth0]`), an IPv4-mapped IPv6 address (write the IPv4
   address), the unspecified address, multicast, and port 0. A named port (`:https`) is
   refused by the parser.
3. Each rejection is a typed error (`ErrInvalidControllerEndpoint`,
   `ErrInvalidCollectorEndpoint`, `ErrInvalidSPIREServer`); relayd fails to start.
4. `IPAddressAllow=` is generated from the validated config by
   `/usr/lib/systemd/system-generators/tetragon-relay-generator` (step 8a B2): one line per
   distinct endpoint address, /32 or /128. The unit keeps `IPAddressDeny=any`. The
   generator uses the same `internal/config` parser and validation as relayd, so the two
   can't disagree about what the config means. If the config is missing or invalid it
   writes nothing, and relayd can reach nothing (fail closed).

## Consequences

- No DNS lookups by relayd. TLS peer identity is the SPIFFE ID, never a host name, so
  nothing is lost there.
- The allow-list is exactly the configured endpoints. It does not include ports:
  `IPAddressAllow=` is per address (systemd.resource-control(5)); ports are enforced by
  the SELinux module's `name_connect` rules (step 8a D1) and by the switch (architecture
  11.2).
- Editing relay.yaml needs `systemctl daemon-reload` before the restart, so the generator
  runs again. install.md says so. Without the reload, relayd starts with the new config
  but the old allow-list, and connections to new endpoints fail closed.
- A site that moves a controller re-addresses it in relay.yaml, not in DNS.
