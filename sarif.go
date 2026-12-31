// SPDX-License-Identifier: Apache-2.0

package mcpfirewall

import "fmt"

// SarifLog models an OASIS SARIF 2.1.0 firewall audit report.
type SarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []SarifRun `json:"runs"`
}

type SarifRun struct {
	Tool    SarifTool     `json:"tool"`
	Results []SarifResult `json:"results"`
}

type SarifTool struct {
	Driver SarifDriver `json:"driver"`
}

type SarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []SarifRule `json:"rules"`
}

type SarifRule struct {
	ID               string         `json:"id"`
	ShortDescription SarifMessage   `json:"shortDescription"`
	Properties       map[string]any `json:"properties,omitempty"`
}

type SarifResult struct {
	RuleID  string       `json:"ruleId"`
	Level   string       `json:"level"`
	Message SarifMessage `json:"message"`
}

type SarifMessage struct {
	Text string `json:"text"`
}

// BuildSarif210 emits an OASIS SARIF 2.1.0 JSON log from a firewall Decision.
func BuildSarif210(dec Decision) SarifLog {
	seen := make(map[string]bool)
	rules := make([]SarifRule, 0, len(dec.Violations))
	results := make([]SarifResult, 0, len(dec.Violations))

	for _, v := range dec.Violations {
		if !seen[v.RuleID] {
			seen[v.RuleID] = true
			rules = append(rules, SarifRule{
				ID:               v.RuleID,
				ShortDescription: SarifMessage{Text: fmt.Sprintf("MCP Firewall %s guard", v.Category)},
				Properties:       map[string]any{"tags": []string{"mcp", "agentic-ai", "owasp-asi", v.Category}},
			})
		}
		results = append(results, SarifResult{
			RuleID:  v.RuleID,
			Level:   "error",
			Message: SarifMessage{Text: fmt.Sprintf("[%s] %s (%s): %s", v.Severity, dec.ToolName, v.Category, v.Message)},
		})
	}

	return SarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []SarifRun{{
			Tool: SarifTool{
				Driver: SarifDriver{
					Name:           "syzygy-airs-mcp-firewall-go",
					Version:        Version,
					InformationURI: "https://syzygy-pqc.eu/?dealroom=commercial",
					Rules:          rules,
				},
			},
			Results: results,
		}},
	}
}
