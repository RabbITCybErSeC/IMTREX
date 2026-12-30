package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func proxyPoolTestAddress(suffix string, index int) string {
	return fmt.Sprintf("http://ProxyPoolTest-%s-%d.Example/path?x=1", suffix, index)
}

func saveProxyPoolSetting(t *testing.T, d *DB, key string) (string, bool) {
	t.Helper()
	var raw string
	err := d.QueryRow(`SELECT value FROM settings WHERE key=$1`, key).Scan(&raw)
	if err != nil {
		return "", false
	}
	return raw, true
}

func restoreProxyPoolSetting(t *testing.T, d *DB, key, raw string, existed bool) {
	t.Helper()
	if existed {
		_, _ = d.Exec(`UPDATE settings SET value=$2, updated_at=now() WHERE key=$1`, key, raw)
		return
	}
	_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, key)
}

func TestProxyPoolNormalizeAddress(t *testing.T) {
	cases := []struct {
		input string
		want  string
	}{
		{input: "HTTP://Example.COM", want: "http://example.com:80"},
		{input: " https://Example.COM:0443/path?query=1#frag ", want: "https://example.com:443"},
		{input: "socks5://User:Pass@Proxy.Example:01080", want: "socks5://User:Pass@proxy.example:1080"},
		{input: "socks5://proxy.example", want: "socks5://proxy.example:1080"},
		{input: "http://[::ffff:192.0.2.1]:8080/ignored", want: "http://192.0.2.1:8080"},
		{input: "http://user@proxy.example:8080", want: "http://user@proxy.example:8080"},
	}
	for _, testCase := range cases {
		got, err := NormalizeProxyAddress(testCase.input)
		if err != nil || got != testCase.want {
			t.Fatalf("NormalizeProxyAddress(%q) = %q, %v; want %q", testCase.input, got, err, testCase.want)
		}
	}
	invalid := []string{"", "proxy.example:8080", "ftp://proxy.example:21", "http://", "http://proxy.example:70000", "http://proxy.example:abc"}
	for _, raw := range invalid {
		if got, err := NormalizeProxyAddress(raw); err == nil {
			t.Fatalf("NormalizeProxyAddress(%q) = %q, want error", raw, got)
		}
	}
}

func TestProxyPoolCRUDAndState(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	ctx := context.Background()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	originalGlobal, hadGlobal := saveProxyPoolSetting(t, d, "global_proxy")
	originalCheckURL, hadCheckURL := saveProxyPoolSetting(t, d, "proxy_check_url")
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM proxy_pool WHERE label LIKE $1`, "pp-db-test-%"+suffix+"%")
		restoreProxyPoolSetting(t, d, "global_proxy", originalGlobal, hadGlobal)
		restoreProxyPoolSetting(t, d, "proxy_check_url", originalCheckURL, hadCheckURL)
	})

	labelA := "pp-db-test-a-" + suffix
	entryA, err := d.CreateProxyPoolEntry(ctx, labelA, proxyPoolTestAddress(suffix, 1), true)
	if err != nil {
		t.Fatalf("CreateProxyPoolEntry A: %v", err)
	}
	if entryA.Address != fmt.Sprintf("http://proxypooltest-%s-1.example:80", suffix) {
		t.Fatalf("stored normalized address = %q", entryA.Address)
	}
	if _, err := d.CreateProxyPoolEntry(ctx, "pp-db-test-dup-"+suffix, "HTTP://PROXYPOOLTEST-"+strings.ToUpper(suffix)+"-1.EXAMPLE:80/other", true); !errors.Is(err, ErrProxyPoolDuplicate) {
		t.Fatalf("duplicate error = %v, want ErrProxyPoolDuplicate", err)
	}

	marshaled, err := json.Marshal(entryA)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(marshaled), "proxypooltest") || !strings.Contains(string(marshaled), MaskedProxyAddress) || !strings.Contains(string(marshaled), `"address_set":true`) {
		t.Fatalf("marshaled proxy entry leaked or missed mask: %s", marshaled)
	}

	entryB, err := d.CreateProxyPoolEntry(ctx, "pp-db-test-b-"+suffix, proxyPoolTestAddress(suffix, 2), true)
	if err != nil {
		t.Fatalf("CreateProxyPoolEntry B: %v", err)
	}
	if _, err := d.RecordProxyPoolCheck(ctx, entryB, true, "203.0.113.9"); err != nil {
		t.Fatalf("RecordProxyPoolCheck: %v", err)
	}
	checkedB, err := d.GetProxyPoolEntry(ctx, entryB.ID)
	if err != nil || checkedB == nil || checkedB.LastCheckOK == nil || !*checkedB.LastCheckOK || checkedB.EgressIP != "203.0.113.9" || checkedB.LastCheckAt == nil {
		t.Fatalf("checked entry = %+v, %v", checkedB, err)
	}
	if _, err := d.RecordProxyPoolCheck(ctx, entryB, false, "198.51.100.1"); !errors.Is(err, ErrProxyPoolEdited) {
		t.Fatalf("stale check error = %v, want ErrProxyPoolEdited", err)
	}
	newLabel := "pp-db-test-b-renamed-" + suffix
	renamedB, err := d.UpdateProxyPoolEntry(ctx, entryB.ID, &newLabel, nil, nil)
	if err != nil || renamedB.Label != newLabel || renamedB.EgressIP != "203.0.113.9" {
		t.Fatalf("rename update = %+v, %v", renamedB, err)
	}
	newAddress := proxyPoolTestAddress(suffix, 3)
	addressedB, err := d.UpdateProxyPoolEntry(ctx, entryB.ID, nil, &newAddress, nil)
	if err != nil {
		t.Fatalf("address update: %v", err)
	}
	if addressedB.EgressIP != "" || addressedB.LastCheckAt != nil || addressedB.LastCheckOK != nil {
		t.Fatalf("address change did not clear check fields: %+v", addressedB)
	}
	if _, err := d.UpdateProxyPoolEntry(ctx, entryB.ID, nil, &newAddress, nil); err != nil {
		t.Fatalf("same-address update: %v", err)
	}
	dupAddress := proxyPoolTestAddress(suffix, 1)
	if _, err := d.UpdateProxyPoolEntry(ctx, entryB.ID, nil, &dupAddress, nil); !errors.Is(err, ErrProxyPoolDuplicate) {
		t.Fatalf("duplicate address update error = %v, want ErrProxyPoolDuplicate", err)
	}

	activated, err := d.ActivateProxyPoolEntry(ctx, entryA.ID)
	if err != nil || !activated.Active {
		t.Fatalf("Activate A = %+v, %v", activated, err)
	}
	globalValue, ok, err := d.GetSetting("global_proxy")
	if err != nil || !ok || globalValue != entryA.Address {
		t.Fatalf("global_proxy = %q, ok=%v, err=%v; want %q", globalValue, ok, err, entryA.Address)
	}
	disable := false
	if _, err := d.UpdateProxyPoolEntry(ctx, entryA.ID, nil, nil, &disable); !errors.Is(err, ErrProxyPoolActive) {
		t.Fatalf("disable active error = %v, want ErrProxyPoolActive", err)
	}
	if err := d.DeleteProxyPoolEntry(ctx, entryA.ID); !errors.Is(err, ErrProxyPoolActive) {
		t.Fatalf("delete active error = %v, want ErrProxyPoolActive", err)
	}
	activatedB, err := d.ActivateProxyPoolEntry(ctx, entryB.ID)
	if err != nil || !activatedB.Active {
		t.Fatalf("Activate B = %+v, %v", activatedB, err)
	}
	oldA, err := d.GetProxyPoolEntry(ctx, entryA.ID)
	if err != nil || oldA == nil || oldA.Active {
		t.Fatalf("old active A = %+v, %v", oldA, err)
	}
	disabled := false
	if _, err := d.CreateProxyPoolEntry(ctx, "pp-db-test-disabled-"+suffix, proxyPoolTestAddress(suffix, 4), disabled); err != nil {
		t.Fatalf("create disabled: %v", err)
	}
	entries, err := d.ListProxyPool(ctx)
	if err != nil {
		t.Fatalf("ListProxyPool: %v", err)
	}
	var disabledID int64
	for _, entry := range entries {
		if entry.Label == "pp-db-test-disabled-"+suffix {
			disabledID = entry.ID
		}
	}
	if disabledID == 0 {
		t.Fatal("disabled entry missing from list")
	}
	if _, err := d.ActivateProxyPoolEntry(ctx, disabledID); !errors.Is(err, ErrProxyPoolDisabled) {
		t.Fatalf("activate disabled error = %v, want ErrProxyPoolDisabled", err)
	}
	if err := d.SetGlobalProxySettingDeactivatingPool(ctx, "http://manual.example:8080"); err != nil {
		t.Fatalf("SetGlobalProxySettingDeactivatingPool: %v", err)
	}
	manualValue, ok, err := d.GetSetting("global_proxy")
	if err != nil || !ok || manualValue != "http://manual.example:8080" {
		t.Fatalf("manual global_proxy = %q, ok=%v, err=%v", manualValue, ok, err)
	}
	afterManual, err := d.GetProxyPoolEntry(ctx, entryB.ID)
	if err != nil || afterManual == nil || afterManual.Active {
		t.Fatalf("entry B after manual global proxy = %+v, %v", afterManual, err)
	}
	if err := d.DeleteProxyPoolEntry(ctx, entryB.ID); err != nil {
		t.Fatalf("delete B: %v", err)
	}
	if err := d.DeleteProxyPoolEntry(ctx, entryA.ID); err != nil {
		t.Fatalf("delete A: %v", err)
	}

	checkURL := "https://check.example/path?token=abc"
	if err := d.SetProxyCheckURL(checkURL); err != nil {
		t.Fatalf("SetProxyCheckURL: %v", err)
	}
	var rawCheckURL string
	if err := d.QueryRow(`SELECT value FROM settings WHERE key='proxy_check_url'`).Scan(&rawCheckURL); err != nil {
		t.Fatal(err)
	}
	if !isEncryptedText(rawCheckURL) || strings.Contains(rawCheckURL, "check.example") {
		t.Fatalf("proxy_check_url stored unsealed: %q", rawCheckURL)
	}
	gotCheckURL, err := d.GetProxyCheckURL()
	if err != nil || gotCheckURL != checkURL {
		t.Fatalf("GetProxyCheckURL = %q, %v; want %q", gotCheckURL, err, checkURL)
	}
	if _, err := d.Exec(`UPDATE settings SET value='https://plain.example/probe' WHERE key='proxy_check_url'`); err != nil {
		t.Fatal(err)
	}
	if got, err := d.GetProxyCheckURL(); err != nil || got != "https://plain.example/probe" {
		t.Fatalf("plaintext GetProxyCheckURL = %q, %v", got, err)
	}
	if err := d.SetSetting("proxy_check_url", checkURL); err != nil {
		t.Fatalf("SetSetting proxy_check_url: %v", err)
	}
	if err := d.QueryRow(`SELECT value FROM settings WHERE key='proxy_check_url'`).Scan(&rawCheckURL); err != nil {
		t.Fatal(err)
	}
	if !isEncryptedText(rawCheckURL) || strings.Contains(rawCheckURL, "check.example") {
		t.Fatalf("SetSetting proxy_check_url stored unsealed: %q", rawCheckURL)
	}
	if got, err := d.GetProxyCheckURL(); err != nil || got != checkURL {
		t.Fatalf("GetProxyCheckURL after SetSetting = %q, %v; want %q", got, err, checkURL)
	}
}

func TestCryptoRotateProxyPoolSecrets(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	ctx := context.Background()
	oldBox, err := d.secretBox()
	if err != nil {
		t.Fatal(err)
	}
	newBox := mustSecretBox(t, 0x63)
	rotated := false
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	originalCheckURL, hadCheckURL := saveProxyPoolSetting(t, d, "proxy_check_url")
	var entryID int64
	t.Cleanup(func() {
		if rotated {
			_ = d.RotateSecretKey(context.Background(), newBox, oldBox)
			d.setSecretBox(oldBox)
		}
		if entryID > 0 {
			_, _ = d.Exec(`DELETE FROM proxy_pool WHERE id=$1`, entryID)
		}
		restoreProxyPoolSetting(t, d, "proxy_check_url", originalCheckURL, hadCheckURL)
	})

	entry, err := d.CreateProxyPoolEntry(ctx, "pp-db-test-rotate-"+suffix, proxyPoolTestAddress(suffix, 9), true)
	if err != nil {
		t.Fatalf("CreateProxyPoolEntry: %v", err)
	}
	entryID = entry.ID
	checkURL := "https://check.example/rotate?token=1"
	if err := d.SetProxyCheckURL(checkURL); err != nil {
		t.Fatalf("SetProxyCheckURL: %v", err)
	}
	oldEnc := rotateTestRawString(t, d, `SELECT address_enc FROM proxy_pool WHERE id=$1`, entry.ID)
	oldHMAC := rotateTestRawString(t, d, `SELECT address_hmac FROM proxy_pool WHERE id=$1`, entry.ID)
	oldURL := rotateTestRawString(t, d, `SELECT value FROM settings WHERE key=$1`, "proxy_check_url")

	if err := d.RotateSecretKey(ctx, oldBox, newBox); err != nil {
		t.Fatalf("RotateSecretKey: %v", err)
	}
	rotated = true
	newEnc := rotateTestRawString(t, d, `SELECT address_enc FROM proxy_pool WHERE id=$1`, entry.ID)
	newHMAC := rotateTestRawString(t, d, `SELECT address_hmac FROM proxy_pool WHERE id=$1`, entry.ID)
	if newEnc == oldEnc || newHMAC == oldHMAC {
		t.Fatalf("rotation did not change proxy ciphertext/hmac: enc changed=%v hmac changed=%v", newEnc != oldEnc, newHMAC != oldHMAC)
	}
	rotateTestAssertTextRotated(t, newEnc, proxyPoolAddressAAD, entry.Address, oldBox, newBox)
	newURL := rotateTestRawString(t, d, `SELECT value FROM settings WHERE key=$1`, "proxy_check_url")
	if newURL == oldURL {
		t.Fatal("rotation did not change proxy_check_url ciphertext")
	}
	rotateTestAssertTextRotated(t, newURL, settingAAD("proxy_check_url"), checkURL, oldBox, newBox)
	if _, err := d.CreateProxyPoolEntry(ctx, "pp-db-test-rotate-dup-"+suffix, proxyPoolTestAddress(suffix, 9), true); !errors.Is(err, ErrProxyPoolDuplicate) {
		t.Fatalf("duplicate after rotation error = %v, want ErrProxyPoolDuplicate", err)
	}
	if _, err := d.GetProxyCheckURL(); err != nil {
		t.Fatalf("GetProxyCheckURL after rotation: %v", err)
	}
	listed, err := d.GetProxyPoolEntry(ctx, entry.ID)
	if err != nil || listed == nil || listed.Address != entry.Address {
		t.Fatalf("GetProxyPoolEntry after rotation = %+v, %v", listed, err)
	}
}
