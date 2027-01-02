package server

import (
	"context"
	"log"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func (runtime *pbRuntime) registerCacheInvalidationHooks() {
	app := runtime.store
	server := runtime.server
	invalidate := func(event *core.RecordEvent) error {
		if event != nil && event.Record != nil && event.Record.Collection() != nil {
			server.invalidateForRecordChange(event.Record.Collection().Name)
		}
		return event.Next()
	}
	app.OnRecordAfterCreateSuccess().BindFunc(invalidate)
	app.OnRecordAfterUpdateSuccess().BindFunc(invalidate)
	app.OnRecordAfterDeleteSuccess().BindFunc(invalidate)
}

func (server *Server) invalidateForRecordChange(collection string) {
	if server == nil {
		return
	}
	switch collection {
	case "llm_profiles", "agents":
		server.invalidateProfileAgents()
	case "agent_visibility", "agent_skill_visibility", "agent_triggers", "tools", "mcp_servers":
		server.invalidateTaskAgents()
	case "intercept_rules", "asset_intercept_rules", "task_intercept_rules":
		if server.m != nil && server.m.interceptor != nil {
			server.m.interceptor.Invalidate()
		}
	case "traffic_rewrite_rules":
		if server.m != nil {
			service := &trafficRewriteService{server: server}
			if err := service.reloadRewriteRules(context.Background()); err != nil {
				log.Printf("[traffic] reload rewrite rules after record change: %v", err)
			}
		}
	}
}
