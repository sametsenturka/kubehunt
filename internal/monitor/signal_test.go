package monitor

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/detect"
	"github.com/sametsenturka/kubehunt/internal/store"
)

func TestSignals(t *testing.T) {
	world := newWorld(t)
	id := world.add(Signal, "severity:>=medium", Settings{})
	world.check()
	world.expect(id, store.MonitorNoData, "no_data")
	world.scan("prod")
	clusters, err := world.Store.Clusters(t.Context())
	if err != nil || len(clusters) != 1 {
		t.Fatal(clusters, err)
	}
	service, number := detect.New(world.Store), 0
	send := func(user, resource string) {
		t.Helper()
		number++
		name, subresource, _ := strings.Cut(resource, "/")
		event, _ := json.Marshal(map[string]any{
			"kind": "Event", "apiVersion": "audit.k8s.io/v1", "auditID": fmt.Sprint(number), "stage": "ResponseComplete", "verb": "create", "user": map[string]any{"username": user},
			"objectRef": map[string]any{"resource": name, "subresource": subresource, "namespace": "shop", "name": "web"}, "responseStatus": map[string]any{"code": 201}, "stageTimestamp": world.now.Format(time.RFC3339Nano),
		})
		batch, err := detect.Read(strings.NewReader(string(event)))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := service.Take(t.Context(), clusters[0].ID, batch); err != nil {
			t.Fatal(err)
		}
		world.now = world.now.Add(time.Minute)
		world.check()
	}
	send("dana", "configmaps")
	world.expect(id, store.MonitorNormal, "no_data, recovered")
	send("dana", "pods/exec")
	world.expect(id, store.MonitorAlarm, "no_data, recovered, alarm")
	message := world.sent(id)[2]
	if len(message.Findings) != 1 || message.Findings[0].Title != "Command or shell in a pod" || !strings.Contains(message.Findings[0].URL, "/signals/1?") || message.Findings[0].Object != "dana" {
		t.Errorf("message = %+v", message)
	}
	// More events of a known signal are no news, and another identity is.
	send("dana", "pods/exec")
	world.expect(id, store.MonitorAlarm, "no_data, recovered, alarm")
	send("eren", "pods/exec")
	if kinds := world.kinds(id); strings.Count(kinds, "alarm") != 2 {
		t.Errorf("a second attacker sends %q", kinds)
	}
	world.write(func(tx *store.Tx) error {
		for signal := range int64(2) {
			item, err := tx.Signal(signal + 1)
			if err != nil {
				return err
			}
			if err := tx.DecideSignal(item.ID, item.Version, store.SignalClosed, "test", "", "dana"); err != nil {
				return err
			}
		}
		return nil
	})
	world.check()
	if world.state(id) != store.MonitorNormal {
		t.Errorf("state after the end = %q", world.state(id))
	}
	world.write(func(tx *store.Tx) error {
		log, err := tx.AuditLog(clusters[0].ID, world.now)
		if err != nil {
			return err
		}
		log.Silent = true
		return tx.SaveAuditLog(log)
	})
	world.check()
	if world.state(id) != store.MonitorNoData {
		t.Errorf("a silent log looks safe: %q", world.state(id))
	}
}
