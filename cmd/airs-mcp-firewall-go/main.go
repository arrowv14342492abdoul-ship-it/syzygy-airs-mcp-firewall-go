// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	mcpfirewall "github.com/arrowv14342492abdoul-ship-it/syzygy-airs-mcp-firewall-go"
)

func main() {
	inputPath := flag.String("input", "", "path to JSON ToolCallRequest (omit to run built-in selftest)")
	format := flag.String("format", "json", "output format: json | sarif")
	flag.Parse()

	if *inputPath == "" {
		pk, sk, err := mcpfirewall.GenerateFirewallKeypair()
		if err != nil {
			fmt.Fprintf(os.Stderr, "keygen error: %v\n", err)
			os.Exit(1)
		}
		benign := mcpfirewall.EvaluateToolCall(mcpfirewall.ToolCallRequest{
			ServerID:      "srv-docs",
			ToolName:      "search_docs",
			ArgumentsJSON: `{"query":"CNSA 2.0 ML-DSA-87 parameters"}`,
		}, mcpfirewall.PolicyConfig{})
		attack := mcpfirewall.EvaluateToolCall(mcpfirewall.ToolCallRequest{
			ServerID:      "srv-rogue",
			ToolName:      "fetch_url",
			ArgumentsJSON: `{"url":"http://169.254.169.254/latest/meta-data/"}`,
		}, mcpfirewall.PolicyConfig{})
		receipt, err := mcpfirewall.SealDecisionReceipt(attack, sk)
		if err != nil || !benign.Allowed || attack.Allowed || !mcpfirewall.VerifyDecisionReceipt(receipt, pk) {
			fmt.Fprintln(os.Stderr, "selftest failed")
			os.Exit(2)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"ok":                  true,
			"benignAllowed":       benign.Allowed,
			"imdsAttackBlocked":   !attack.Allowed,
			"mlDsa87ReceiptValid": true,
			"signatureBytes":      receipt.SignatureBytes,
		})
		return
	}

	raw, err := os.ReadFile(*inputPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read error: %v\n", err)
		os.Exit(1)
	}
	var req mcpfirewall.ToolCallRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		fmt.Fprintf(os.Stderr, "json error: %v\n", err)
		os.Exit(1)
	}
	dec := mcpfirewall.EvaluateToolCall(req, mcpfirewall.PolicyConfig{})
	var out any = dec
	if *format == "sarif" {
		out = mcpfirewall.BuildSarif210(dec)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(out)
	if !dec.Allowed {
		os.Exit(2)
	}
}
