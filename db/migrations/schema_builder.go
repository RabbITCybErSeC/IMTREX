package migrations

import (
	"fmt"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/types"
)

func textField(name string) core.Field {
	return &core.TextField{Name: name, Max: defaultTextMax}
}

func longTextField(name string) core.Field {
	return &core.TextField{Name: name, Max: longTextMax}
}

func hiddenTextField(name string) core.Field {
	return &core.TextField{Name: name, Max: defaultTextMax, Hidden: true}
}

func jsonField(name string) core.Field {
	return &core.JSONField{Name: name, MaxSize: defaultJSONMax}
}

func hiddenJSONField(name string) core.Field {
	return &core.JSONField{Name: name, MaxSize: defaultJSONMax, Hidden: true}
}

func numberField(name string) core.Field {
	return &core.NumberField{Name: name, OnlyInt: true}
}

func decimalField(name string) core.Field {
	return &core.NumberField{Name: name}
}

func boolField(name string) core.Field {
	return &core.BoolField{Name: name}
}

func dateField(name string) core.Field {
	return &core.DateField{Name: name}
}

func createdField() core.Field {
	return &core.AutodateField{Name: "created", OnCreate: true}
}

func updatedField() core.Field {
	return &core.AutodateField{Name: "updated", OnCreate: true, OnUpdate: true}
}

func rulesFor(name string) (collectionRules, error) {
	_, canWrite := directReadWriteCollections[name]
	_, canRead := directReadOnlyCollections[name]
	if !canWrite && !canRead {
		return collectionRules{}, fmt.Errorf("collection %s has no API rule classification", name)
	}
	rule := authenticatedUserRule
	rules := collectionRules{
		list: types.Pointer(rule),
		view: types.Pointer(rule),
	}
	if canWrite {
		rules.create = types.Pointer(rule)
		rules.update = types.Pointer(rule)
		rules.delete = types.Pointer(rule)
	}
	return rules, nil
}

func ensureDomainCollections(app core.App, specs []collectionSpec) error {
	collections := make(map[string]*core.Collection, len(specs))
	for _, spec := range specs {
		existing, err := app.FindCollectionByNameOrId(spec.name)
		if err == nil {
			collections[spec.name] = existing
			continue
		}
		collections[spec.name] = core.NewBaseCollection(spec.name)
	}
	for _, spec := range specs {
		collection := collections[spec.name]
		rules, err := rulesFor(spec.name)
		if err != nil {
			return err
		}
		for _, field := range spec.fields {
			if collection.Fields.GetByName(field.GetName()) == nil {
				collection.Fields.Add(field)
			}
		}
		for _, relation := range spec.relations {
			if collection.Fields.GetByName(relation.name) != nil {
				continue
			}
			target := collections[relation.target]
			if target == nil {
				target, err = app.FindCollectionByNameOrId(relation.target)
				if err != nil {
					return fmt.Errorf("find relation target %s for %s.%s: %w", relation.target, spec.name, relation.name, err)
				}
				collections[relation.target] = target
			}
			field := &core.RelationField{
				Name:          relation.name,
				CollectionId:  target.Id,
				CascadeDelete: relation.cascadeDelete,
			}
			if relation.multiple {
				field.MaxSelect = 9999
			}
			collection.Fields.Add(field)
		}
		collection.ListRule = rules.list
		collection.ViewRule = rules.view
		collection.CreateRule = rules.create
		collection.UpdateRule = rules.update
		collection.DeleteRule = rules.delete
		for _, index := range spec.indexes {
			collection.AddIndex(index.name, index.unique, index.columns, index.where)
		}
		// SaveNoValidate avoids relation forward-reference validation while still
		// running the collection save hooks that sync tables and indexes.
		if err := app.SaveNoValidate(collection); err != nil {
			return fmt.Errorf("save %s collection: %w", spec.name, err)
		}
	}
	return nil
}

func ensureSettingsUpdatedField(app core.App) error {
	collection, err := app.FindCollectionByNameOrId(settingsCollectionName)
	if err != nil {
		return fmt.Errorf("find %s collection: %w", settingsCollectionName, err)
	}
	changed := false
	if valueField, ok := collection.Fields.GetByName("value").(*core.TextField); ok && valueField != nil && !valueField.Hidden {
		valueField.Hidden = true
		changed = true
	}
	if collection.Fields.GetByName("updated") == nil {
		collection.Fields.Add(updatedField())
		changed = true
	}
	if !changed {
		return nil
	}
	if err := app.Save(collection); err != nil {
		return fmt.Errorf("update %s collection fields: %w", settingsCollectionName, err)
	}
	return nil
}

func deleteCollections(app core.App, specs []collectionSpec) error {
	for index := len(specs) - 1; index >= 0; index-- {
		name := specs[index].name
		collection, err := app.FindCollectionByNameOrId(name)
		if err != nil {
			continue
		}
		if err := app.Delete(collection); err != nil {
			return fmt.Errorf("delete %s collection: %w", name, err)
		}
	}
	return nil
}
