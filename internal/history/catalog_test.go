package history

import (
	"errors"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/entity"
	"github.com/sametsenturka/kubehunt/internal/store"
)

func TestTheCatalogKeepsTheHistoryOfAnAsset(t *testing.T) {
	database, clock := open(t, "")
	shop := func(uid string) domain.ScanResult {
		result := result()
		result.State.Deployments = []domain.Workload{{Metadata: domain.Metadata{Namespace: "shop", Name: "web", UID: uid, Labels: map[string]string{"tier": "front", "api-token": "hunter2-hunter2"}},
			Template: domain.PodTemplate{Labels: map[string]string{"app": "web"}, Spec: domain.PodSpec{ServiceAccountName: "web"}}}}
		result.State.ServiceAccounts = []domain.ServiceAccount{{Metadata: domain.Metadata{Namespace: "shop", Name: "web"}}}
		result.State.Services = []domain.Service{{Metadata: domain.Metadata{Namespace: "shop", Name: "web"}, Selector: map[string]string{"app": "web"}}}
		return result
	}
	recorded := scan(t, database, shop("one"))
	id, err := database.AssetByObject(t.Context(), recorded.ClusterID, "Deployment/shop/web", store.Everything)
	if err != nil {
		t.Fatal(err)
	}
	find := func() store.Entity {
		t.Helper()
		item, err := database.Asset(t.Context(), id, store.Everything)
		if err != nil {
			t.Fatal(err)
		}
		return item
	}
	web := find()
	if web.State != store.AssetPresent || !web.RecreatedAt.IsZero() || web.Labels["tier"] != "front" || web.Labels["api-token"] != entity.Redacted {
		t.Errorf("%+v", web)
	}
	related, err := database.RelatedAssets(t.Context(), id, store.Everything)
	if err != nil || len(related) != 2 {
		t.Errorf("%+v %v", related, err)
	}
	for _, item := range related {
		if want := map[string]string{"Service": store.RelationServes, "ServiceAccount": store.RelationRunsAs}[item.Kind]; item.Relation != want || item.Outgoing != (item.Kind == "ServiceAccount") {
			t.Errorf("%+v", item)
		}
	}
	if err := database.Write(t.Context(), func(tx *store.Tx) error { return tx.SetOwner(id, web.Version, "store", "", "dana") }); err != nil {
		t.Fatal(err)
	}

	// Somebody deletes the workload and creates it again.
	clock.advance(time.Hour)
	scan(t, database, shop("two"))
	web = find()
	if web.RecreatedAt.IsZero() || web.Owner != "store" || web.Team != "store" || !web.FirstSeen.Before(web.LastSeen) {
		t.Errorf("%+v", web)
	}
	changes, err := database.ResourceChanges(t.Context(), store.ChangeFilter{Access: store.Everything, Object: "Deployment/shop/web", Limit: 5})
	if err != nil || len(changes) == 0 || changes[0].Type != store.ChangeRecreated {
		t.Errorf("%+v %v", changes, err)
	}

	// A kind that the scan cannot read is not gone.
	clock.advance(time.Hour)
	blind := shop("two")
	blind.State.Deployments, blind.State.Gaps = nil, []domain.CollectionGap{{Kind: domain.KindDeployments, Reason: "forbidden"}}
	scan(t, database, blind)
	if state := find().State; state != store.AssetNotObserved {
		t.Errorf("the state is %q", state)
	}
	clock.advance(time.Hour)
	scan(t, database, result())
	if state := find().State; state != store.AssetGone {
		t.Errorf("the state is %q", state)
	}
	// It stays for 90 days, and longer while the choice of a person counts.
	version := find().Version
	for _, step := range []struct {
		days   int
		forget bool
		want   error
	}{{91, false, nil}, {0, true, store.ErrNotFound}} {
		if step.forget {
			if err := database.Write(t.Context(), func(tx *store.Tx) error { return tx.SetOwner(id, version, "", "", "dana") }); err != nil {
				t.Fatal(err)
			}
		}
		clock.advance(time.Duration(step.days) * 24 * time.Hour)
		if err := database.Expire(t.Context()); err != nil {
			t.Fatal(err)
		}
		if _, err := database.Asset(t.Context(), id, store.Everything); !errors.Is(err, step.want) {
			t.Errorf("after %d more days: %v", step.days, err)
		}
	}
}
