package agent

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"strings"
	"testing"

	"github.com/RabbITCybErSeC/IMTREX/db"
)

func gzipBytes(t *testing.T, body []byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := gzip.NewWriter(&buffer)
	if _, err := writer.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func zlibBytes(t *testing.T, body []byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := zlib.NewWriter(&buffer)
	if _, err := writer.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func flateBytes(t *testing.T, body []byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer, err := flate.NewWriter(&buffer, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func validVerifyInput(body []byte) VerificationInput {
	return VerificationInput{
		POELevel:   3,
		VulnClass:  "SQL Injection",
		Quotes:     []string{"SQL_ERROR_TOKEN_42"},
		AssetHosts: []string{"app.example.com"},
		Traffic: []VerificationTraffic{{
			Live:         true,
			URL:          "https://app.example.com/search?q=1",
			ResponseBody: body,
		}},
	}
}

func TestVerifyFindingGzipQuoteAutoVerifies(t *testing.T) {
	body := []byte("prefix SQL_ERROR_TOKEN_42 suffix")
	input := validVerifyInput(gzipBytes(t, body))
	input.Traffic[0].ContentEncoding = "gzip"
	result := VerifyFinding(input)
	if result.Status != db.VerificationVerified || !result.Verified || result.POELevel != 3 {
		t.Fatalf("gzip quote did not verify: %+v", result)
	}
}

func TestVerifyFindingDeflateAndQuoteExtraction(t *testing.T) {
	body := []byte("the marker SQL_ERROR_TOKEN_42 appears here")
	for name, encoded := range map[string][]byte{
		"zlib": zlibBytes(t, body),
		"raw":  flateBytes(t, body),
	} {
		t.Run(name, func(t *testing.T) {
			input := validVerifyInput(encoded)
			input.Traffic[0].ContentEncoding = "deflate"
			input.Quotes = nil
			input.Evidence = `response contained "SQL_ERROR_TOKEN_42" verbatim`
			result := VerifyFinding(input)
			if result.Status != db.VerificationVerified {
				t.Fatalf("deflate quote did not verify: %+v", result)
			}
		})
	}
}

func TestVerifyFindingGzipBombFailsClosed(t *testing.T) {
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	chunk := make([]byte, 64<<10)
	for written := 0; written <= 5<<20; written += len(chunk) {
		if _, err := writer.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	input := validVerifyInput(compressed.Bytes())
	input.Traffic[0].ContentEncoding = "gzip"
	result := VerifyFinding(input)
	if result.Status == db.VerificationVerified || result.Verified || !strings.Contains(result.Note, "exceeds") {
		t.Fatalf("gzip bomb was not rejected cleanly: %+v", result)
	}
}

func TestVerifyFindingUnsupportedEncodingsNotAssessed(t *testing.T) {
	for _, encoding := range []string{"br", "zstd"} {
		input := validVerifyInput([]byte("plain body SQL_ERROR_TOKEN_42"))
		input.Traffic[0].ResponseHead = "HTTP/1.1 200 OK\r\nContent-Encoding: " + encoding + "\r\n"
		result := VerifyFinding(input)
		if result.Status != db.VerificationNotAssessed || result.Verified {
			t.Fatalf("encoding %s: %+v", encoding, result)
		}
	}
}

func TestVerifyFindingRequiresMissingQuoteHostLiveAndPOE(t *testing.T) {
	body := []byte("response without the expected marker")
	if result := VerifyFinding(validVerifyInput(body)); result.Status != db.VerificationUnverified || result.Verified {
		t.Fatalf("mismatched quote verified: %+v", result)
	}
	input := validVerifyInput(gzipBytes(t, []byte("SQL_ERROR_TOKEN_42")))
	input.Traffic[0].ContentEncoding = "gzip"
	input.AssetHosts = []string{"other.example.com"}
	if result := VerifyFinding(input); result.Status != db.VerificationUnverified || !strings.Contains(result.Note, "host") {
		t.Fatalf("host mismatch should stay unverified: %+v", result)
	}
	input = validVerifyInput(gzipBytes(t, []byte("SQL_ERROR_TOKEN_42")))
	input.Traffic[0].ContentEncoding = "gzip"
	input.Traffic[0].Live = false
	if result := VerifyFinding(input); result.Status != db.VerificationUnverified || result.Verified {
		t.Fatalf("non-live traffic verified: %+v", result)
	}
	input = validVerifyInput(gzipBytes(t, []byte("SQL_ERROR_TOKEN_42")))
	input.Traffic[0].ContentEncoding = "gzip"
	input.POELevel = 2
	if result := VerifyFinding(input); result.Status != db.VerificationUnverified || result.Verified {
		t.Fatalf("low POE verified: %+v", result)
	}
	input = validVerifyInput(gzipBytes(t, []byte("SQL_ERROR_TOKEN_42")))
	input.Traffic[0].ContentEncoding = "gzip"
	input.Quotes = nil
	input.Evidence = "no quoted marker in evidence"
	if result := VerifyFinding(input); result.Status != db.VerificationUnverified {
		t.Fatalf("missing quote verified: %+v", result)
	}
}

func corsVerifyInput(body []byte) VerificationInput {
	input := validVerifyInput(body)
	input.VulnClass = "CORS misconfiguration"
	input.Traffic[0].ResponseHead = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nAccess-Control-Allow-Origin: https://app.example.com\r\n"
	input.Traffic[0].RequestHead = "GET /api HTTP/1.1\r\nHost: app.example.com\r\nOrigin: https://app.example.com\r\n"
	return input
}

func TestVerifyFindingCORSProofRules(t *testing.T) {
	body := []byte("header body SQL_ERROR_TOKEN_42")
	if result := VerifyFinding(corsVerifyInput(gzipBytes(t, body))); result.Status != db.VerificationVerified {
		t.Fatalf("valid CORS proof did not verify: %+v", result)
	}

	mismatched := corsVerifyInput(gzipBytes(t, body))
	mismatched.Traffic[0].ResponseHead = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nAccess-Control-Allow-Origin: https://evil.example\r\n"
	if result := VerifyFinding(mismatched); result.Status != db.VerificationUnverified || !strings.Contains(result.Note, "does not match") {
		t.Fatalf("mismatched ACAO was not rejected: %+v", result)
	}

	wildcard := corsVerifyInput(gzipBytes(t, body))
	wildcard.Traffic[0].ResponseHead = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Credentials: true\r\n"
	if result := VerifyFinding(wildcard); result.Status != db.VerificationUnverified || !strings.Contains(result.Note, "credentials") {
		t.Fatalf("wildcard with credentials was not rejected: %+v", result)
	}

	badOrigin := corsVerifyInput(gzipBytes(t, body))
	badOrigin.Traffic[0].RequestHead = "GET /api HTTP/1.1\r\nHost: app.example.com\r\nOrigin: https://app.example.com/path\r\n"
	if result := VerifyFinding(badOrigin); result.Status != db.VerificationUnverified || !strings.Contains(result.Note, "RFC 6454") {
		t.Fatalf("malformed Origin was not rejected: %+v", result)
	}
}
