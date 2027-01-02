package db

import (
	"fmt"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

var sequencedCollections = []string{
	"activity",
	"conversation_activities",
	"exploration_nodes",
	"tasks",
	"findings",
	"server_logs",
	"notification_events",
	"side_question_requests",
	"llm_context",
	"skill_usage",
	"tool_usage",
	"llm_usage",
	"llm_records",
}

func NextSequence(app core.App, name string) (int64, error) {
	if name == "" {
		return 0, fmt.Errorf("sequence name is required")
	}
	var value int64
	err := app.NonconcurrentDB().NewQuery(`
		INSERT INTO _imtrex_sequences (name, val) VALUES ({:name}, 1)
		ON CONFLICT(name) DO UPDATE SET val = val + 1
		RETURNING val`).Bind(dbx.Params{"name": name}).Row(&value)
	if err != nil {
		return 0, fmt.Errorf("next sequence %s: %w", name, err)
	}
	return value, nil
}

func registerSequenceHooks(app core.App) {
	app.OnRecordCreate(sequencedCollections...).BindFunc(func(event *core.RecordEvent) error {
		if event.Record.IsNew() && event.Record.GetInt("seq") == 0 {
			value, err := NextSequence(event.App, event.Record.Collection().Name)
			if err != nil {
				return err
			}
			event.Record.Set("seq", value)
		}
		return event.Next()
	})
	app.OnRecordCreate("side_question_requests").BindFunc(func(event *core.RecordEvent) error {
		if event.Record.IsNew() && event.Record.GetInt("ordinal") == 0 {
			value, err := NextSequence(event.App, "side_question_requests.ordinal")
			if err != nil {
				return err
			}
			event.Record.Set("ordinal", value)
		}
		return event.Next()
	})
}
