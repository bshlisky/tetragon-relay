//go:build !testca

package main

// buildFlavor is "production" in a build without the testca tag (step 8a
// C6). It is reported in Hello and audited at startup.
const buildFlavor = "production"
