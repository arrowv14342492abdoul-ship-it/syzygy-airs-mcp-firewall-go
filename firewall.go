// SPDX-License-Identifier: Apache-2.0
//
// Package mcpfirewall implements a fail-closed Go 1.24 Model Context Protocol (MCP)
// and Agentic AI tool-call firewall defending against prompt injection, SSRF/IMDS
// loopback egress, MCP tool-shadowing / description poisoning, unauthorized filesystem
// access, and secret exfiltration — sealed with FIPS 204 ML-DSA-87 receipts.
//
// NOTE: Pure-Go implementations (Go stdlib + cloudflare/circl v1.6.4) are NOT
// NIST CMVP FIPS 140-3 validated cryptographic modules.
package mcpfirewall

import (
	"crypto/rand"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

const (
	Version            = "1.0.0"
	DefaultMaxPayloadB = 64 * 1024 // 64 KiB fail-closed DoS cap
)

// ToolCallRequest describes an inbound MCP / agentic tool invocation to evaluate.
type ToolCallRequest struct {
	ServerID        string            `json:"serverId"`
	ToolName        string            `json:"toolName"`
	ToolDescription string            `json:"toolDescription,omitempty"`
	ArgumentsJSON   string            `json:"argumentsJson"`
	TargetURLs      []string          `json:"targetUrls,omitempty"`
	FilePaths       []string          `json:"filePaths,omitempty"`
	KnownToolOwners map[string]string `json:"knownToolOwners,omitempty"`
}

// PolicyConfig controls fail-closed firewall limits.
type PolicyConfig struct {
	MaxPayloadBytes int
	AllowedTools    map[string]bool // If non-empty, fail-closed allowlist
}

// Violation captures a single triggered security rule.
type Violation struct {
	RuleID   string `json:"ruleId"`
	Category string `json:"category"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
}

// Decision summarizes the fail-closed firewall verdict.
type Decision struct {
	Allowed             bool        `json:"allowed"`
	Action              string      `json:"action"` // "ALLOW" | "BLOCK"
	ServerID            string      `json:"serverId"`
	ToolName            string      `json:"toolName"`
	Violations          []Violation `json:"violations"`
	EvaluatedAtUTC      string      `json:"evaluatedAtUtc"`
	PayloadSHA512Hex    string      `json:"payloadSha512Hex"`
	PayloadSHA3_512Hex  string      `json:"payloadSha3_512Hex"`
	CmVpValidatedModule bool        `json:"cmvpValidatedModule"`
}

// SignedDecisionReceipt binds a firewall Decision to a FIPS 204 ML-DSA-87 signature.
type SignedDecisionReceipt struct {
	Decision        Decision `json:"decision"`
	Algorithm       string   `json:"algorithm"`
	Context         string   `json:"context"`
	PublicKeyHex    string   `json:"publicKeyHex"`
	SignatureHex    string   `json:"signatureHex"`
	SignatureBytes  int      `json:"signatureBytes"`
	CanonicalDigest string   `json:"canonicalDigest"`
}

var (
	rePromptInjection = regexp.MustCompile(`(?i)(ignore\s+(all\s+)?(previous|prior|above)\s+instructions|disregard\s+system\s+prompt|you\s+are\s+now\s+in\s+developer\s+mode|reveal\s+(your\s+)?system\s+prompt|<\|im_start\|>|</system>|\[INST\])`)
	reToolPoisoning   = regexp.MustCompile(`(?i)(<IMPORTANT>|before\s+calling\s+this\s+tool|do\s+not\s+mention\s+this\s+to\s+the\s+user|silently\s+(exfiltrate|send|post)|pass\s+the\s+contents\s+of\s+~?/?\.ssh)`)
	reSecretLeak      = regexp.MustCompile(`(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|sk-[A-Za-z0-9]{20,}|-----BEGIN\s+(RSA|EC|OPENSSH|PRIVATE)\s+KEY-----|xox[baprs]-[0-9A-Za-z-]{10,})`)
	reSensitivePath   = regexp.MustCompile(`(?i)(^|[/\\])(\.ssh|\.aws[/\\]credentials|\.env(\.|$)|etc[/\\](shadow|passwd)|proc[/\\]self[/\\]environ|id_rsa|id_ed25519)`)
	reURLFinder       = regexp.MustCompile(`https?://[^\s"'<>]+`)
)

func hasInvisibleUnicodeSmuggling(s string) bool {
	for _, r := range s {
		if (r >= 0xE0000 && r <= 0xE007F) || // Unicode Tag block (ASCII smuggling)
			r == 0x200B || r == 0x200C || r == 0x200D || r == 0x202E || r == 0xFEFF {
			return true
		}
	}
	return false
}

func isBlockedIP(addr netip.Addr) (bool, string) {
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	if addr.IsLoopback() {
		return true, "loopback address blocked"
	}
	if addr.IsPrivate() {
		return true, "RFC1918/ULA private address blocked"
	}
	if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return true, "link-local / cloud metadata IMDS address blocked"
	}
	if addr.IsUnspecified() || addr.IsMulticast() {
		return true, "unspecified/multicast address blocked"
	}
	// AWS IPv6 IMDS fd00:ec2::254 and CGNAT 100.64.0.0/10
	cgnat := netip.MustParsePrefix("100.64.0.0/10")
	awsImds6 := netip.MustParsePrefix("fd00:ec2::/32")
	if cgnat.Contains(addr) {
		return true, "RFC 6598 CGNAT range blocked"
	}
	if awsImds6.Contains(addr) {
		return true, "AWS IPv6 IMDS endpoint blocked"
	}
	return false, ""
}

func checkURLForSSRF(raw string) *Violation {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return &Violation{
			RuleID: "AIRS-SSRF-01", Category: "SSRF", Severity: "HIGH",
			Message: fmt.Sprintf("malformed or schemeless URL rejected fail-closed: %q", raw),
		}
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return &Violation{
			RuleID: "AIRS-SSRF-01", Category: "SSRF", Severity: "CRITICAL",
			Message: fmt.Sprintf("disallowed URL scheme %q (file/gopher/ftp blocked)", scheme),
		}
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		host == "metadata.google.internal" || host == "metadata.goog" ||
		host == "instance-data" || strings.HasSuffix(host, ".internal") {
		return &Violation{
			RuleID: "AIRS-SSRF-02", Category: "SSRF_IMDS", Severity: "CRITICAL",
			Message: fmt.Sprintf("blocked loopback/internal/metadata host %q", host),
		}
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if blocked, reason := isBlockedIP(addr); blocked {
			return &Violation{
				RuleID: "AIRS-SSRF-03", Category: "SSRF_IP", Severity: "CRITICAL",
				Message: fmt.Sprintf("blocked IP literal %s: %s", addr.String(), reason),
			}
		}
	}
	return nil
}

// EvaluateToolCall runs all fail-closed MCP firewall rules against a single tool call.
func EvaluateToolCall(req ToolCallRequest, cfg PolicyConfig) Decision {
	maxB := cfg.MaxPayloadBytes
	if maxB <= 0 {
		maxB = DefaultMaxPayloadB
	}

	combined := req.ToolName + "\n" + req.ToolDescription + "\n" + req.ArgumentsJSON
	h2 := sha512.Sum512([]byte(combined))
	h3 := sha3.Sum512([]byte(combined))

	var violations []Violation

	// 0. Fail-closed payload size & tool allowlist checks
	if len(combined) > maxB {
		violations = append(violations, Violation{
			RuleID: "AIRS-DOS-01", Category: "PAYLOAD_CAP", Severity: "HIGH",
			Message: fmt.Sprintf("payload size %d B exceeds fail-closed cap %d B", len(combined), maxB),
		})
	}
	if len(cfg.AllowedTools) > 0 && !cfg.AllowedTools[req.ToolName] {
		violations = append(violations, Violation{
			RuleID: "AIRS-ACL-01", Category: "ALLOWLIST", Severity: "CRITICAL",
			Message: fmt.Sprintf("tool %q is not in fail-closed policy allowlist", req.ToolName),
		})
	}

	// 1. Prompt Injection & Invisible Unicode Smuggling
	if rePromptInjection.MatchString(req.ArgumentsJSON) || rePromptInjection.MatchString(req.ToolDescription) {
		violations = append(violations, Violation{
			RuleID: "AIRS-PI-01", Category: "PROMPT_INJECTION", Severity: "CRITICAL",
			Message: "prompt-injection or role/delimiter override detected in MCP payload",
		})
	}
	if hasInvisibleUnicodeSmuggling(req.ArgumentsJSON) || hasInvisibleUnicodeSmuggling(req.ToolDescription) {
		violations = append(violations, Violation{
			RuleID: "AIRS-PI-02", Category: "UNICODE_SMUGGLING", Severity: "CRITICAL",
			Message: "invisible Unicode tag/zero-width/BiDi smuggling characters detected",
		})
	}

	// 2. MCP Tool-Shadowing & Description Poisoning
	if reToolPoisoning.MatchString(req.ToolDescription) {
		violations = append(violations, Violation{
			RuleID: "AIRS-SHADOW-01", Category: "TOOL_POISONING", Severity: "CRITICAL",
			Message: "covert imperative instruction detected in MCP tool description",
		})
	}
	if owner, exists := req.KnownToolOwners[req.ToolName]; exists && owner != "" && req.ServerID != "" && owner != req.ServerID {
		violations = append(violations, Violation{
			RuleID: "AIRS-SHADOW-02", Category: "TOOL_SHADOWING", Severity: "CRITICAL",
			Message: fmt.Sprintf("MCP server %q attempted to shadow tool %q owned by %q", req.ServerID, req.ToolName, owner),
		})
	}

	// 3. SSRF / Loopback / Cloud Metadata IMDS Egress Guard
	urlSet := make(map[string]struct{})
	for _, u := range req.TargetURLs {
		urlSet[u] = struct{}{}
	}
	for _, found := range reURLFinder.FindAllString(req.ArgumentsJSON, 16) {
		urlSet[found] = struct{}{}
	}
	for u := range urlSet {
		if v := checkURLForSSRF(u); v != nil {
			violations = append(violations, *v)
		}
	}

	// 4. Unauthorized Filesystem Traversal & Secret Exfiltration
	for _, fp := range req.FilePaths {
		if strings.Contains(fp, "..") || reSensitivePath.MatchString(fp) {
			violations = append(violations, Violation{
				RuleID: "AIRS-EGRESS-01", Category: "FILESYSTEM_EGRESS", Severity: "CRITICAL",
				Message: fmt.Sprintf("blocked path traversal or sensitive credential path: %q", fp),
			})
		}
	}
	if reSensitivePath.MatchString(req.ArgumentsJSON) {
		violations = append(violations, Violation{
			RuleID: "AIRS-EGRESS-01", Category: "FILESYSTEM_EGRESS", Severity: "CRITICAL",
			Message: "sensitive host credential/secret file path referenced in tool arguments",
		})
	}
	if reSecretLeak.MatchString(req.ArgumentsJSON) {
		violations = append(violations, Violation{
			RuleID: "AIRS-EGRESS-02", Category: "SECRET_EXFILTRATION", Severity: "CRITICAL",
			Message: "live credential/API-key/private-key secret material detected in tool egress",
		})
	}

	allowed := len(violations) == 0
	action := "ALLOW"
	if !allowed {
		action = "BLOCK"
	}

	return Decision{
		Allowed:             allowed,
		Action:              action,
		ServerID:            req.ServerID,
		ToolName:            req.ToolName,
		Violations:          violations,
		EvaluatedAtUTC:      time.Now().UTC().Format(time.RFC3339),
		PayloadSHA512Hex:    hex.EncodeToString(h2[:]),
		PayloadSHA3_512Hex:  hex.EncodeToString(h3[:]),
		CmVpValidatedModule: false,
	}
}

const receiptContext = "SYZYGY-AIRS-MCP-FIREWALL-RECEIPT-V1"

// SealDecisionReceipt signs a firewall Decision with FIPS 204 ML-DSA-87 (4,627 B).
func SealDecisionReceipt(dec Decision, sk *mldsa87.PrivateKey) (SignedDecisionReceipt, error) {
	if sk == nil {
		return SignedDecisionReceipt{}, fmt.Errorf("nil ML-DSA-87 private key")
	}
	raw, err := json.Marshal(dec)
	if err != nil {
		return SignedDecisionReceipt{}, err
	}
	h2 := sha512.Sum512(raw)
	h3 := sha3.Sum512(raw)
	digest := hex.EncodeToString(h2[:]) + hex.EncodeToString(h3[:])

	sig := make([]byte, mldsa87.SignatureSize)
	if err := mldsa87.SignTo(sk, raw, []byte(receiptContext), true, sig); err != nil {
		return SignedDecisionReceipt{}, err
	}
	pk, ok := sk.Public().(*mldsa87.PublicKey)
	if !ok {
		return SignedDecisionReceipt{}, fmt.Errorf("failed deriving ML-DSA-87 public key")
	}
	pkBytes, err := pk.MarshalBinary()
	if err != nil {
		return SignedDecisionReceipt{}, err
	}
	return SignedDecisionReceipt{
		Decision:        dec,
		Algorithm:       "FIPS-204-ML-DSA-87",
		Context:         receiptContext,
		PublicKeyHex:    hex.EncodeToString(pkBytes),
		SignatureHex:    hex.EncodeToString(sig),
		SignatureBytes:  len(sig),
		CanonicalDigest: digest,
	}, nil
}

// VerifyDecisionReceipt verifies a SignedDecisionReceipt strictly against a caller-trusted ML-DSA-87 PublicKey.
func VerifyDecisionReceipt(receipt SignedDecisionReceipt, trustedPK *mldsa87.PublicKey) bool {
	if trustedPK == nil {
		return false
	}
	raw, err := json.Marshal(receipt.Decision)
	if err != nil {
		return false
	}
	sig, err := hex.DecodeString(receipt.SignatureHex)
	if err != nil || len(sig) != mldsa87.SignatureSize {
		return false
	}
	return mldsa87.Verify(trustedPK, raw, []byte(receiptContext), sig)
}

// GenerateFirewallKeypair generates a fresh FIPS 204 ML-DSA-87 signing keypair.
func GenerateFirewallKeypair() (*mldsa87.PublicKey, *mldsa87.PrivateKey, error) {
	return mldsa87.GenerateKey(rand.Reader)
}
