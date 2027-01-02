package migrations

import (
	"fmt"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	pbmigrations "ganigeorgiev.com/pocketbase/pocketbase/migrations"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/types"
)

const (
	usersCollectionName    = "users"
	settingsCollectionName = "settings"
	sequencesTableName     = "_imtrex_sequences"
)

func init() {
	pbmigrations.Register(upAuthBootstrap, downAuthBootstrap, "0001_auth_bootstrap.go")
}

func upAuthBootstrap(app core.App) error {
	if err := ensureUsersCollection(app); err != nil {
		return err
	}
	if err := ensureSettingsCollection(app); err != nil {
		return err
	}
	_, err := app.DB().NewQuery(`CREATE TABLE IF NOT EXISTS ` + sequencesTableName + ` (name TEXT PRIMARY KEY, val INTEGER NOT NULL)`).Execute()
	if err != nil {
		return fmt.Errorf("create %s table: %w", sequencesTableName, err)
	}
	return nil
}

func downAuthBootstrap(app core.App) error {
	if collection, err := app.FindCollectionByNameOrId(settingsCollectionName); err == nil {
		if err := app.Delete(collection); err != nil {
			return fmt.Errorf("delete %s collection: %w", settingsCollectionName, err)
		}
	}
	if _, err := app.DB().NewQuery(`DROP TABLE IF EXISTS ` + sequencesTableName).Execute(); err != nil {
		return fmt.Errorf("drop %s table: %w", sequencesTableName, err)
	}
	return nil
}

func ensureUsersCollection(app core.App) error {
	collection, err := app.FindCollectionByNameOrId(usersCollectionName)
	if err != nil {
		collection = core.NewAuthCollection(usersCollectionName)
	} else {
		collection.Fields.RemoveByName("name")
		collection.Fields.RemoveByName("avatar")
	}

	collection.Fields.Add(
		&core.EmailField{Name: "email", Required: false},
		&core.TextField{Name: "username", Required: true, Max: 255},
		&core.PasswordField{Name: "password", Min: 12, Max: 72},
		&core.TextField{Name: "source", Max: 32},
		&core.BoolField{Name: "break_glass"},
		&core.DateField{Name: "disabled_at"},
		&core.AutodateField{Name: "created", OnCreate: true},
		&core.AutodateField{Name: "updated", OnCreate: true, OnUpdate: true},
	)

	ownerRule := "id = @request.auth.id"
	collection.ListRule = types.Pointer(ownerRule)
	collection.ViewRule = types.Pointer(ownerRule)
	collection.CreateRule = nil
	collection.UpdateRule = nil
	collection.DeleteRule = nil
	collection.AuthRule = types.Pointer("disabled_at = ''")
	collection.ManageRule = nil

	collection.PasswordAuth = core.PasswordAuthConfig{
		Enabled:        true,
		IdentityFields: []string{"username"},
	}
	collection.OAuth2 = core.OAuth2Config{}
	collection.OTP.Enabled = false
	collection.MFA.Enabled = false
	collection.AuthAlert.Enabled = false

	collection.AddIndex("idx_users_username", true, "`username` COLLATE NOCASE", "")
	collection.AddIndex("idx_users_email", true, "`email`", "`email` != ''")

	// PocketBase validates PasswordField.Max against 71 even though bcrypt accepts 72 bytes;
	// IMTREX keeps the documented 72-byte ceiling and validates record input directly.
	if err := app.SaveNoValidate(collection); err != nil {
		return fmt.Errorf("save %s collection: %w", usersCollectionName, err)
	}
	return nil
}

func ensureSettingsCollection(app core.App) error {
	collection, err := app.FindCollectionByNameOrId(settingsCollectionName)
	if err != nil {
		collection = core.NewBaseCollection(settingsCollectionName)
	}

	collection.Fields.Add(
		&core.TextField{Name: "key", Required: true, Max: 255},
		&core.TextField{Name: "value"},
	)
	collection.ListRule = nil
	collection.ViewRule = nil
	collection.CreateRule = nil
	collection.UpdateRule = nil
	collection.DeleteRule = nil
	collection.AddIndex("idx_settings_key", true, "`key`", "")

	if err := app.Save(collection); err != nil {
		return fmt.Errorf("save %s collection: %w", settingsCollectionName, err)
	}
	return nil
}
