package server

import (
	"testing"

	"github.com/RabbITCybErSeC/IMTREX/agent"
	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/intercept"
)

func TestPocketBaseDirectWritesInvalidateRuntimeCaches(t *testing.T) {
	srv, store := newPBTestServer(t)
	srv.m = &Manager{pg: store, interceptor: intercept.New(store)}
	srv.provByProfile = map[string]*provEntry{"cached": {}}
	srv.profChatAgents = map[string]*agent.ChatAgent{"cached": {}}

	profile := &db.LLMProfile{Name: "cache-invalidation", Format: "openai", Model: "m", APIKey: "k"}
	id, err := store.SaveProfile(profile)
	if err != nil {
		t.Fatal(err)
	}
	if len(srv.provByProfile) != 0 || len(srv.profChatAgents) != 0 {
		t.Fatalf("profile caches not invalidated: providers=%d chats=%d", len(srv.provByProfile), len(srv.profChatAgents))
	}
	loaded, err := store.ProfileByID(id)
	if err != nil || loaded == nil {
		t.Fatalf("load profile: %v %v", loaded, err)
	}
	loaded.Name = "cache-invalidation-2"
	if _, err := store.SaveProfile(loaded); err != nil {
		t.Fatal(err)
	}
	srv.provByProfile = map[string]*provEntry{"cached": {}}
	if _, err := store.SaveProfile(loaded); err != nil {
		t.Fatal(err)
	}
	if len(srv.provByProfile) != 0 {
		t.Fatalf("profile cache not invalidated on update")
	}

	rule, err := store.CreateInterceptRule("cache invalidation rule", "tool_input", "string", "before", "deny", "before", 1, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	if decision, matched := srv.m.interceptor.Match("Bash", []byte(`{"command":"before"}`)); !matched || decision.Action != "deny" {
		t.Fatalf("initial rule match: %+v matched=%v", decision, matched)
	}
	if _, err := store.UpdateInterceptRule(rule.ID, "cache invalidation rule", "tool_input", "string", "after", "allow", "after", 1, true, false, 0, "deny"); err != nil {
		t.Fatal(err)
	}
	if decision, matched := srv.m.interceptor.Match("Bash", []byte(`{"command":"after"}`)); !matched || decision.Action != "allow" {
		t.Fatalf("updated rule not visible after direct PB write: %+v matched=%v", decision, matched)
	}
	if decision, matched := srv.m.interceptor.Match("Bash", []byte(`{"command":"before"}`)); matched && decision.Action == "deny" {
		t.Fatalf("stale rule remained cached: %+v", decision)
	}
}
