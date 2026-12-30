package db

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func uniqueChatBridgeName(t *testing.T) string {
	t.Helper()
	return fmt.Sprintf("chatbridge-test-%d", time.Now().UnixNano())
}

func uniqueNonceHash(t *testing.T, label string) string {
	t.Helper()
	digest := sha256.Sum256([]byte(fmt.Sprintf("%s-%d", label, time.Now().UnixNano())))
	return fmt.Sprintf("%x", digest[:])
}

func TestChatBridgeStoreLifecycle(t *testing.T) {
	database, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer database.Close()
	ctx := context.Background()

	created, err := database.CreateChatBridge(ctx, ChatBridge{
		Kind:           "telegram",
		Name:           uniqueChatBridgeName(t),
		Enabled:        false,
		BotToken:       "123456:ABCDEF-secret-token",
		AllowedChatIDs: []string{"100"},
		AllowedUserIDs: []string{"7"},
		ShareText:      false,
	})
	if err != nil {
		t.Fatalf("CreateChatBridge: %v", err)
	}
	if created == nil || created.ID <= 0 {
		t.Fatalf("created bridge = %+v", created)
	}
	t.Cleanup(func() { _, _ = database.DeleteChatBridge(context.Background(), created.ID) })
	if created.ConfigVersion != 1 || created.Enabled || created.ShareText {
		t.Fatalf("created defaults = %+v", created)
	}
	if created.BotToken != "123456:ABCDEF-secret-token" {
		t.Fatalf("created bot token did not round-trip: %q", created.BotToken)
	}
	if len(created.AllowedChatIDs) != 1 || created.AllowedChatIDs[0] != "100" ||
		len(created.AllowedUserIDs) != 1 || created.AllowedUserIDs[0] != "7" {
		t.Fatalf("created allowlists = %+v", created)
	}

	var sealedToken string
	if err := database.QueryRowContext(ctx, `SELECT bot_token_enc FROM chat_bridges WHERE id=$1`, created.ID).Scan(&sealedToken); err != nil {
		t.Fatalf("read sealed token: %v", err)
	}
	if !strings.HasPrefix(sealedToken, "enc:v1:") || strings.Contains(sealedToken, "ABCDEF") {
		t.Fatalf("bot token is not sealed at rest: %q", sealedToken)
	}

	updated, err := database.UpdateChatBridge(ctx, ChatBridge{
		ID:             created.ID,
		Kind:           "telegram",
		Name:           created.Name,
		Enabled:        true,
		BotToken:       created.BotToken,
		AllowedChatIDs: []string{"100", "200"},
		AllowedUserIDs: []string{"7"},
		ShareText:      true,
	})
	if err != nil {
		t.Fatalf("UpdateChatBridge: %v", err)
	}
	if updated == nil || updated.ConfigVersion != 2 || !updated.Enabled || !updated.ShareText {
		t.Fatalf("updated bridge = %+v", updated)
	}
	if len(updated.AllowedChatIDs) != 2 || updated.AllowedChatIDs[1] != "200" {
		t.Fatalf("updated allowlists = %+v", updated)
	}

	rotated, err := database.UpdateChatBridge(ctx, ChatBridge{
		ID:             updated.ID,
		Kind:           updated.Kind,
		Name:           updated.Name,
		Enabled:        updated.Enabled,
		BotToken:       "654321:NEWTOKEN-secret",
		AllowedChatIDs: updated.AllowedChatIDs,
		AllowedUserIDs: updated.AllowedUserIDs,
		ShareText:      updated.ShareText,
	})
	if err != nil {
		t.Fatalf("UpdateChatBridge rotate: %v", err)
	}
	if rotated.ConfigVersion != 3 || rotated.BotToken != "654321:NEWTOKEN-secret" {
		t.Fatalf("rotated bridge = %+v", rotated)
	}
	var rotatedSealed string
	if err := database.QueryRowContext(ctx, `SELECT bot_token_enc FROM chat_bridges WHERE id=$1`, created.ID).Scan(&rotatedSealed); err != nil {
		t.Fatalf("read rotated token: %v", err)
	}
	if strings.Contains(rotatedSealed, "NEWTOKEN") {
		t.Fatalf("rotated token is stored in plaintext: %q", rotatedSealed)
	}

	bridges, err := database.ListChatBridges(ctx)
	if err != nil {
		t.Fatalf("ListChatBridges: %v", err)
	}
	found := false
	for _, bridge := range bridges {
		if bridge.ID == created.ID {
			found = true
			if bridge.ConfigVersion != 3 || bridge.BotToken != "654321:NEWTOKEN-secret" {
				t.Fatalf("listed bridge = %+v", bridge)
			}
		}
	}
	if !found {
		t.Fatal("created chat bridge missing from list")
	}

	deleted, err := database.DeleteChatBridge(ctx, created.ID)
	if err != nil || !deleted {
		t.Fatalf("DeleteChatBridge = %v, %v", deleted, err)
	}
	if remaining, err := database.GetChatBridge(ctx, created.ID); err != nil || remaining != nil {
		t.Fatalf("GetChatBridge after delete = %+v, %v", remaining, err)
	}
	if deletedAgain, err := database.DeleteChatBridge(ctx, created.ID); err != nil || deletedAgain {
		t.Fatalf("second DeleteChatBridge = %v, %v", deletedAgain, err)
	}
}

func TestChatBridgeApprovalAtomicConsume(t *testing.T) {
	database, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer database.Close()
	ctx := context.Background()

	bridge, err := database.CreateChatBridge(ctx, ChatBridge{
		Kind:     "telegram",
		Name:     uniqueChatBridgeName(t),
		Enabled:  true,
		BotToken: "123456:approval-token",
	})
	if err != nil {
		t.Fatalf("CreateChatBridge: %v", err)
	}
	t.Cleanup(func() { _, _ = database.DeleteChatBridge(context.Background(), bridge.ID) })

	nonce := uniqueNonceHash(t, "main")
	saved, err := database.CreateChatBridgeApproval(ctx, ChatBridgeApproval{
		BridgeID:      bridge.ID,
		ApprovalID:    42,
		NonceSHA256:   nonce,
		ConfigVersion: bridge.ConfigVersion,
		ExpiresAt:     time.Now().Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("CreateChatBridgeApproval: %v", err)
	}
	if saved.ID <= 0 || saved.ApprovalID != 42 || saved.ConsumedAt != nil {
		t.Fatalf("saved approval = %+v", saved)
	}
	if exists, err := database.HasChatBridgeApproval(ctx, bridge.ID, 42); err != nil || !exists {
		t.Fatalf("HasChatBridgeApproval = %v, %v", exists, err)
	}
	if exists, err := database.HasChatBridgeApproval(ctx, bridge.ID, 999); err != nil || exists {
		t.Fatalf("HasChatBridgeApproval missing = %v, %v", exists, err)
	}
	if _, consumed, err := database.ConsumeChatBridgeApproval(ctx, bridge.ID+999, nonce, bridge.ConfigVersion); err != nil || consumed {
		t.Fatalf("wrong bridge consumed = %v, %v", consumed, err)
	}
	if _, consumed, err := database.ConsumeChatBridgeApproval(ctx, bridge.ID, nonce, bridge.ConfigVersion+1); err != nil || consumed {
		t.Fatalf("wrong config_version consumed = %v, %v", consumed, err)
	}

	const contenders = 10
	type consumeResult struct {
		approvalID int64
		consumed   bool
		err        error
	}
	results := make(chan consumeResult, contenders)
	var waitGroup sync.WaitGroup
	for index := 0; index < contenders; index++ {
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			approvalID, consumed, err := database.ConsumeChatBridgeApproval(ctx, bridge.ID, nonce, bridge.ConfigVersion)
			results <- consumeResult{approvalID: approvalID, consumed: consumed, err: err}
		}()
	}
	waitGroup.Wait()
	close(results)
	successes := 0
	for result := range results {
		if result.err != nil {
			t.Fatalf("concurrent consume error: %v", result.err)
		}
		if result.consumed {
			successes++
			if result.approvalID != 42 {
				t.Fatalf("consumed approval id = %d, want 42", result.approvalID)
			}
		}
	}
	if successes != 1 {
		t.Fatalf("concurrent consumes succeeded %d times, want 1", successes)
	}
	if _, consumed, err := database.ConsumeChatBridgeApproval(ctx, bridge.ID, nonce, bridge.ConfigVersion); err != nil || consumed {
		t.Fatalf("second consume = %v, %v", consumed, err)
	}

	expiredNonce := uniqueNonceHash(t, "expired")
	if _, err := database.CreateChatBridgeApproval(ctx, ChatBridgeApproval{
		BridgeID:      bridge.ID,
		ApprovalID:    43,
		NonceSHA256:   expiredNonce,
		ConfigVersion: bridge.ConfigVersion,
		ExpiresAt:     time.Now().Add(-time.Minute),
	}); err != nil {
		t.Fatalf("create expired approval: %v", err)
	}
	if _, consumed, err := database.ConsumeChatBridgeApproval(ctx, bridge.ID, expiredNonce, bridge.ConfigVersion); err != nil || consumed {
		t.Fatalf("expired approval consumed = %v, %v", consumed, err)
	}

	revokedNonce := uniqueNonceHash(t, "revoked")
	if _, err := database.CreateChatBridgeApproval(ctx, ChatBridgeApproval{
		BridgeID:      bridge.ID,
		ApprovalID:    44,
		NonceSHA256:   revokedNonce,
		ConfigVersion: bridge.ConfigVersion,
		ExpiresAt:     time.Now().Add(time.Minute),
	}); err != nil {
		t.Fatalf("create revoked approval: %v", err)
	}
	updatedBridge, err := database.UpdateChatBridge(ctx, ChatBridge{
		ID:             bridge.ID,
		Kind:           bridge.Kind,
		Name:           bridge.Name,
		Enabled:        true,
		BotToken:       bridge.BotToken,
		AllowedChatIDs: bridge.AllowedChatIDs,
		AllowedUserIDs: bridge.AllowedUserIDs,
		ShareText:      bridge.ShareText,
	})
	if err != nil {
		t.Fatalf("UpdateChatBridge: %v", err)
	}
	if updatedBridge.ConfigVersion != bridge.ConfigVersion+1 {
		t.Fatalf("config_version = %d, want %d", updatedBridge.ConfigVersion, bridge.ConfigVersion+1)
	}
	if _, consumed, err := database.ConsumeChatBridgeApproval(ctx, bridge.ID, revokedNonce, updatedBridge.ConfigVersion); err != nil || consumed {
		t.Fatalf("approval with stale config_version consumed = %v, %v", consumed, err)
	}

	deleted, err := database.DeleteChatBridge(ctx, bridge.ID)
	if err != nil || !deleted {
		t.Fatalf("DeleteChatBridge = %v, %v", deleted, err)
	}
	var remaining int
	if err := database.QueryRowContext(ctx, `SELECT count(*) FROM chat_bridge_approvals WHERE bridge_id=$1`, bridge.ID).Scan(&remaining); err != nil {
		t.Fatalf("count approvals after delete: %v", err)
	}
	if remaining != 0 {
		t.Fatalf("approvals after bridge delete = %d, want 0", remaining)
	}
}
