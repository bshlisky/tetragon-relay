//go:build testca

package main

// buildFlavor is "lab" in the testca build, which the tetragon-relay-lab
// RPM ships (step 8a C6). It is reported in Hello and audited at startup
// as build_flavor=lab; production controllers must reject it (server
// contract, agent_build_digest allow-list).
const buildFlavor = "lab"
