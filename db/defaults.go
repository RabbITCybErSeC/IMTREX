package db

import "ganigeorgiev.com/pocketbase/pocketbase/core"

func registerDefaultHooks(app core.App) {
	app.OnRecordCreate("exploration_nodes").BindFunc(func(event *core.RecordEvent) error {
		if err := validateExplorationNodeRecord(event.Record); err != nil {
			return err
		}
		if event.Record.IsNew() && event.Record.GetInt("cold_since_round") == 0 {
			event.Record.Set("cold_since_round", -1)
		}
		return event.Next()
	})
	app.OnRecordUpdate("exploration_nodes").BindFunc(func(event *core.RecordEvent) error {
		if err := validateExplorationNodeRecord(event.Record); err != nil {
			return err
		}
		return event.Next()
	})
	app.OnRecordCreate("exploration_edges").BindFunc(func(event *core.RecordEvent) error {
		if err := validateExplorationEdgeRecord(event.Record); err != nil {
			return err
		}
		return event.Next()
	})
	app.OnRecordUpdate("exploration_edges").BindFunc(func(event *core.RecordEvent) error {
		if err := validateExplorationEdgeRecord(event.Record); err != nil {
			return err
		}
		return event.Next()
	})
	app.OnRecordCreate("assets").BindFunc(func(event *core.RecordEvent) error {
		if !event.Record.IsNew() {
			return event.Next()
		}
		for _, name := range []string{"port", "status_code", "content_length"} {
			if event.Record.GetInt(name) == 0 {
				event.Record.Set(name, -1)
			}
		}
		return event.Next()
	})
	app.OnRecordCreate("task_archives").BindFunc(func(event *core.RecordEvent) error {
		if event.Record.IsNew() && event.Record.GetInt("format_version") == 0 {
			event.Record.Set("format_version", 4)
		}
		return event.Next()
	})
}
