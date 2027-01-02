package migrations

import (
	"fmt"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	pbmigrations "ganigeorgiev.com/pocketbase/pocketbase/migrations"
)

func init() {
	pbmigrations.Register(upDomainSchema, downDomainSchema, "0002_domain_schema.go")
}

func allCollectionSpecs() []collectionSpec {
	specs := make([]collectionSpec, 0, len(coreCollectionSpecs)+len(taskAgentCollectionSpecs)+len(runtimeCollectionSpecs))
	specs = append(specs, coreCollectionSpecs...)
	specs = append(specs, taskAgentCollectionSpecs...)
	specs = append(specs, runtimeCollectionSpecs...)
	return specs
}

func upDomainSchema(app core.App) error {
	if err := ensureSettingsUpdatedField(app); err != nil {
		return err
	}
	return ensureDomainCollections(app, allCollectionSpecs())
}

func downDomainSchema(app core.App) error {
	specs := allCollectionSpecs()
	if err := deleteCollections(app, specs); err != nil {
		return err
	}
	collection, err := app.FindCollectionByNameOrId(settingsCollectionName)
	if err != nil {
		return nil
	}
	collection.Fields.RemoveByName("updated")
	if err := app.Save(collection); err != nil {
		return fmt.Errorf("remove %s.updated field: %w", settingsCollectionName, err)
	}
	return nil
}
