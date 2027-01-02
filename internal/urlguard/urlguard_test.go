package urlguard

import (
	"context"
	"syscall"
	"testing"
)

func TestValidateLLMEgressURLRejectsNonPublicTargets(t *testing.T) {
	t.Setenv("IMTREX_LLM_PRIVATE_ENDPOINTS", "")
	blocked := []string{
		"http://127.0.0.1:8080/v1",
		"http://169.254.169.254/latest/meta-data",
		"http://10.0.0.5:8443/v1",
		"http://[::1]:8080/v1",
	}
	for _, rawURL := range blocked {
		if err := ValidateLLMEgressURL(context.Background(), rawURL, false); err == nil {
			t.Errorf("ValidateLLMEgressURL(%s) unexpectedly succeeded", rawURL)
		}
	}
	if err := ValidateLLMEgressURL(context.Background(), "http://127.0.0.1:11434/v1", false); err != nil {
		t.Fatalf("default Ollama endpoint rejected: %v", err)
	}
	t.Setenv("IMTREX_LLM_PRIVATE_ENDPOINTS", "10.0.0.5:8443")
	if err := ValidateLLMEgressURL(context.Background(), "http://10.0.0.5:8443/v1", false); err != nil {
		t.Fatalf("allowlisted private endpoint rejected: %v", err)
	}
	if err := ValidateLLMEgressURL(context.Background(), "socks5://proxy.example:1080", false); err == nil {
		t.Fatal("socks5 proxy accepted without allowSocks")
	}
	if err := ValidateLLMEgressURL(context.Background(), "socks5://proxy.example:1080", true); err != nil {
		t.Fatalf("socks5 proxy rejected with allowSocks: %v", err)
	}
}

func TestValidateMCPURLHonorsAllowLocal(t *testing.T) {
	t.Setenv("IMTREX_MCP_ALLOW_LOCAL", "")
	if err := ValidateMCPURL(context.Background(), "http://127.0.0.1:8080/mcp"); err == nil {
		t.Fatal("MCP local target accepted without opt-in")
	}
	t.Setenv("IMTREX_MCP_ALLOW_LOCAL", "1")
	if err := ValidateMCPURL(context.Background(), "http://127.0.0.1:8080/mcp"); err != nil {
		t.Fatalf("MCP local target rejected with opt-in: %v", err)
	}
	if err := ValidateMCPURL(context.Background(), "file:///etc/passwd"); err == nil {
		t.Fatal("unsupported MCP scheme accepted")
	}
}

func TestLLMDialControlAllowsOnlyConfiguredPrivatePorts(t *testing.T) {
	t.Setenv("IMTREX_LLM_PRIVATE_ENDPOINTS", "")
	dial := LLMDialControl("http://127.0.0.1:11434/v1", "")
	if err := dial("tcp", "127.0.0.1:11434", nil); err != nil {
		t.Fatalf("allowlisted Ollama dial rejected: %v", err)
	}
	if err := dial("tcp", "127.0.0.1:80", nil); err == nil {
		t.Fatal("dial guard allowed a non-allowlisted port")
	}
	publicDial := LLMDialControl("https://api.openai.com/v1", "")
	if err := publicDial("tcp", "10.0.0.5:443", syscall.RawConn(nil)); err == nil {
		t.Fatal("dial guard allowed a private address for a public endpoint")
	}
}

func TestValidateHTTPToolURL(t *testing.T) {
	if err := ValidateHTTPToolURL("https://api.{host}.com/v1", "https://api.example.com/v1", true); err == nil {
		t.Fatal("templated host accepted for a secret-bearing tool")
	}
	if err := ValidateHTTPToolURL("https://api.example.com/v1", "https://evil.example/v1", true); err == nil {
		t.Fatal("cross-origin secret-bearing URL accepted")
	}
	if err := ValidateHTTPToolURL("https://api.example.com/v1", "https://api.example.com/v2", true); err != nil {
		t.Fatalf("same-origin secret-bearing URL rejected: %v", err)
	}
	if err := ValidateHTTPToolURL("https://api.example.com/v1", "ftp://api.example.com/v1", false); err == nil {
		t.Fatal("unsupported scheme accepted")
	}
}

func TestSameLLMOrigin(t *testing.T) {
	cases := []struct {
		name     string
		left     string
		right    string
		wantSame bool
	}{
		{"both empty", "", "", true},
		{"one empty", "https://api.example.com", "", false},
		{"same origin different path", "https://API.example.com:443/v1", "https://api.example.com/v2", true},
		{"different port", "https://api.example.com:8443/v1", "https://api.example.com/v1", false},
		{"different scheme", "http://api.example.com/v1", "https://api.example.com/v1", false},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if got := SameLLMOrigin(testCase.left, testCase.right); got != testCase.wantSame {
				t.Fatalf("SameLLMOrigin(%q, %q) = %v, want %v", testCase.left, testCase.right, got, testCase.wantSame)
			}
		})
	}
}

func TestValidateAndMergeLLMCustomHeaders(t *testing.T) {
	cleaned, err := ValidateLLMCustomHeaders(map[string]string{" X-Token ": "  secret  "})
	if err != nil || cleaned["X-Token"] != "secret" {
		t.Fatalf("ValidateLLMCustomHeaders = %v, %v", cleaned, err)
	}
	if _, err := ValidateLLMCustomHeaders(map[string]string{"Bad\nName": "value"}); err == nil {
		t.Fatal("invalid header name accepted")
	}
	if _, err := ValidateLLMCustomHeaders(map[string]string{"X-Test": "bad\nvalue"}); err == nil {
		t.Fatal("control character in header value accepted")
	}
	merged := MergeLLMCustomHeaders(
		map[string]string{"Authorization": "Bearer stored"},
		map[string]string{"authorization": "__masked__:...stored", "X-New": "new"},
	)
	if merged["authorization"] != "Bearer stored" || merged["X-New"] != "new" {
		t.Fatalf("MergeLLMCustomHeaders = %v", merged)
	}
	if MergeLLMCustomHeaders(map[string]string{"A": "b"}, map[string]string{}) != nil {
		t.Fatal("empty incoming headers must clear stored headers")
	}
}

func TestProxyMatchesRedactedAndMasking(t *testing.T) {
	stored := "http://alice:secret@proxy.internal:8080/path"
	if !ProxyMatchesRedacted("http://alice:***@proxy.internal:8080/path", stored) {
		t.Fatal("matching redacted proxy rejected")
	}
	if ProxyMatchesRedacted("http://***@evil.example:8080/path", stored) {
		t.Fatal("redacted proxy with a different host accepted")
	}
	masked := MaskProxyURL(stored)
	if masked != "http://alice:***@proxy.internal:8080/path" {
		t.Fatalf("MaskProxyURL = %q", masked)
	}
	if !IsMaskedProxyURL(masked) {
		t.Fatalf("IsMaskedProxyURL(%q) = false", masked)
	}
}

func TestValidatePanelMCPConfig(t *testing.T) {
	if err := ValidatePanelMCPConfig(nil); err == nil {
		t.Fatal("nil MCP config accepted")
	}
	t.Setenv("IMTREX_SANDBOX", "off")
	if err := ValidatePanelMCPConfig(&MCPServerConfig{Name: "browser", Transport: "stdio"}); err != nil {
		t.Fatalf("stdio MCP rejected outside sandbox: %v", err)
	}
	t.Setenv("IMTREX_SANDBOX", "required")
	if err := ValidatePanelMCPConfig(&MCPServerConfig{Name: "browser", Transport: "stdio"}); err == nil {
		t.Fatal("stdio MCP accepted in required sandbox mode")
	}
	if err := ValidatePanelMCPConfig(&MCPServerConfig{Name: "remote", Transport: "http"}); err != nil {
		t.Fatalf("http MCP rejected in required sandbox mode: %v", err)
	}
}
