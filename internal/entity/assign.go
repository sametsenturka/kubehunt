package entity

import (
	"errors"
	"slices"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/ownership"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// Reference names the cluster object of an entity.
func Reference(item store.Entity) domain.ResourceReference { return parse(item.Object) }

// parse reads a stored object name. The name of an image contains slashes.
func parse(object string) domain.ResourceReference {
	kind, rest, _ := strings.Cut(object, "/")
	namespace, name, scoped := strings.Cut(rest, "/")
	if !scoped {
		namespace, name = "", rest
	}
	return domain.ResourceReference{Kind: kind, Namespace: namespace, Name: name}
}

// Decide returns the entities of a cluster with the owners that other settings
// would give them. Images lists the workloads that use each image.
func Decide(entities []store.Entity, images map[string][]string, settings ownership.Settings) (*ownership.Index, []store.Entity) {
	declared := make(map[string]store.Declared, len(entities))
	for _, item := range entities {
		declared[item.Object] = item.Declared
	}
	owners := ownership.From(declared, settings)
	decided := make([]store.Entity, len(entities))
	for index, item := range entities {
		var users []domain.ResourceReference
		for _, object := range images[item.Object] {
			users = append(users, parse(object))
		}
		item.Signals = slices.Clone(item.Signals)
		own(&item, owners, users)
		decided[index] = item
	}
	return owners, decided
}

func same(left, right store.Entity) bool {
	return left.Team == right.Team && left.TeamSource == right.TeamSource && left.Environment == right.Environment && left.EnvironmentSource == right.EnvironmentSource &&
		left.Criticality == right.Criticality && left.CriticalitySource == right.CriticalitySource && slices.Equal(left.Signals, right.Signals)
}

// Assign decides the owners of everything in a cluster again, after a person or
// the ownership table changed them. It uses what the last scan read from the
// labels, so nobody has to wait for the next one.
func Assign(tx *store.Tx, cluster string) error {
	settings, err := ownership.Load(tx, cluster)
	if err != nil {
		return err
	}
	entities, err := tx.Entities(store.EntityFilter{Access: store.Everything, Cluster: cluster})
	if err != nil {
		return err
	}
	images, err := tx.ImageUsers(cluster)
	if err != nil {
		return err
	}
	owners, decided := Decide(entities, images, settings)
	teams := make(map[string]string, len(entities))
	for index, item := range decided {
		teams[item.Object] = item.Team
		if !same(entities[index], item) {
			if err := tx.OwnEntity(item); err != nil {
				return err
			}
		}
	}
	resources, err := tx.Resources(cluster)
	if err != nil {
		return err
	}
	for _, item := range resources {
		owner := owners.OfFinding(domain.ResourceReference{Kind: item.Kind, Namespace: item.Namespace, Name: item.Name}, item.Declared)
		if owner.Team != item.Team || string(owner.Source) != item.TeamSource {
			if err := tx.OwnResource(item.ID, owner.Team, string(owner.Source)); err != nil {
				return err
			}
		}
	}
	findings, err := tx.OwnedFindings(cluster)
	if err != nil {
		return err
	}
	for _, item := range findings {
		resource := domain.ResourceReference{Kind: item.Kind, Namespace: item.Namespace, Name: item.Name}
		team, known := teams[store.ObjectName(item.Kind, item.Namespace, item.Name)]
		if !known {
			team = owners.OfFinding(resource, item.Declared).Team
		}
		if team != item.Team {
			if err := tx.OwnFinding(item.ID, team); err != nil {
				return err
			}
		}
	}
	total, unowned, err := tx.AssetCounts(cluster, OwnedKinds())
	if err != nil {
		return err
	}
	if err := tx.CountAssets(cluster, total, unowned); err != nil {
		return err
	}
	if err := errors.Join(tx.RefreshCriticalAssets(cluster), tx.RefreshSignaled(cluster)); err != nil {
		return err
	}
	return SaveScores(tx, cluster)
}
