//go:build testtools

package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/bshlisky/tetragon-relay/internal/verify"
)

// runE3Telemetry implements "bundlesign-test e3-telemetry": sign one
// telemetry policy (ADR 0039 section 11) under an E3 targets key, for
// T-S7. --deny is "type[,type...]=regex[,regex...]" (the regex part may
// be empty). The document is written as given: guardrail-violating
// policies are what T-S7's rejection cases need.
func runE3Telemetry(args []string) error {
	fs := flag.NewFlagSet("e3-telemetry", flag.ContinueOnError)
	keyPath := fs.String("key", "", "targets private key (PKCS#8 PEM) to sign with")
	out := fs.String("out", "", "path to write the signed envelope")
	epoch := fs.Uint64("epoch", 0, "telemetry policy epoch")
	hostUUID := fs.String("host-uuid", "", "target host UUID")
	validity := fs.Duration("validity", 24*time.Hour, "expires - now")
	var types, patterns, deny policyFlag
	fs.Var(&types, "event-type", "allow-listed event type (repeatable)")
	fs.Var(&patterns, "argv-pattern", "added argv redaction pattern (repeatable)")
	fs.Var(&deny, "deny", "deny rule types=regexes (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keyPath == "" || *out == "" || *epoch == 0 || *hostUUID == "" || len(types) == 0 {
		return fmt.Errorf("--key, --out, --epoch, --host-uuid and at least one --event-type are required")
	}
	key, err := readPKCS8ECDSA(*keyPath)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(der)
	signer := &testKey{id: "sha256:" + hex.EncodeToString(sum[:]), ecdsaPriv: key, keyType: "ecdsa-p384", publicB64: base64.StdEncoding.EncodeToString(der)}
	rules := []map[string][]string{}
	for _, d := range deny {
		t, r, ok := strings.Cut(d, "=")
		if !ok || t == "" {
			return fmt.Errorf("--deny %q: want types=regexes", d)
		}
		rule := map[string][]string{"event_types": strings.Split(t, ","), "binary_regex": {}}
		if r != "" {
			rule["binary_regex"] = strings.Split(r, ",")
		}
		rules = append(rules, rule)
	}
	now := time.Now().UTC()
	payload, err := json.Marshal(map[string]any{
		"schema": verify.TelemetryPolicySchema, "policy_id": fmt.Sprintf("e3-telemetry-%d", *epoch), "epoch": *epoch, "scope": "telemetry",
		"targets":    map[string]any{"host_uuids": []string{*hostUUID}, "selector_digest": ""},
		"not_before": now.Add(-5 * time.Minute), "expires": now.Add(*validity),
		"event_types": []string(types), "argv_patterns": append([]string{}, patterns...), "deny_list": rules,
		"provenance": map[string]any{"author": "e3", "approvers": []string{"e3"}, "change_ref": "T-S7", "controller_build": ""},
	})
	if err != nil {
		return err
	}
	env, err := signEnvelope(verify.TelemetryPolicyPayloadType, payload, signer)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, env, 0o644); err != nil { //nolint:gosec // G306: a signed policy is public data
		return err
	}
	fmt.Printf("bundlesign-test: wrote telemetry policy epoch=%d types=%v patterns=%d deny=%d to %s\n", *epoch, []string(types), len(patterns), len(rules), *out)
	return nil
}
