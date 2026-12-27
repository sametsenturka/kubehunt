package connect

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/store"
)

func (world *world) attack(identity string) int64 {
	world.Helper()
	var id int64
	if err := world.Store.Write(world.Context(), func(tx *store.Tx) (err error) {
		clusters, err := tx.Clusters()
		if err != nil {
			return err
		}
		id, err = tx.CreateSignal(store.AuditSignal{ClusterID: clusters[0].ID, Rule: "KDET-005", Title: "Cluster administrator rights given", Severity: string(domain.SeverityCritical), Rank: domain.SeverityCritical.Rank(), Identity: identity, Address: "203.0.113.9", Detail: "Gave cluster-admin to User/eve", FirstAt: tx.Now, LastAt: tx.Now, Count: 1, Objects: []string{"User/eve", "ServiceAccount/shop/web", "Deployment/shop/web"}})
		return err
	}); err != nil {
		world.Fatal(err)
	}
	return id
}

func (world *world) decide(id int64, version int, status string) {
	world.Helper()
	if err := world.Store.Write(world.Context(), func(tx *store.Tx) error {
		return tx.DecideSignal(id, version, status, "expected", "The note stays here", "dana")
	}); err != nil {
		world.Fatal(err)
	}
}

func TestSignalsReachEveryStream(t *testing.T) {
	for _, kind := range []string{Splunk, Datadog, Elastic, HTTP} {
		t.Run(kind, func(t *testing.T) {
			world := newWorld(t, func(w http.ResponseWriter, _ request) { fmt.Fprint(w, `{"errors":false}`) })
			before := datadogAddress
			datadogAddress = world.system.URL + "/%s/api/v2/logs"
			t.Cleanup(func() { datadogAddress = before })
			config := Config{Signals: true, URL: world.system.URL + "/", Site: "datadoghq.eu"}
			if kind == Splunk || kind == Elastic {
				config.URL = ""
			}
			world.scan("prod", problem("shop/old", domain.SeverityHigh))
			world.attack("early")
			world.add(kind, "", config)
			quiet := world.add(File, "", Config{File: "findings.jsonl"})
			id := world.attack("dana")
			world.decide(id, 1, store.SignalReview)
			world.decide(id, 2, store.SignalClosed)
			world.run()
			requests := world.system.got()
			if len(requests) != 1 {
				t.Fatalf("%d requests, and one connection wants signals", len(requests))
			}
			events := splitEvents(t, kind, requests[0].body)
			if kind == Elastic {
				if len(events) != 6 || events[1]["event"].(map[string]any)["kind"] != "alert" || events[1]["user"].(map[string]any)["name"] != "dana" {
					t.Fatalf("events %v", events)
				}
				return
			}
			if len(events) != 3 {
				t.Fatalf("%d events", len(events))
			}
			switch kind {
			case Splunk:
				if events[0]["sourcetype"] != splunkSignalType || events[0]["event"].(map[string]any)["identity"] != "dana" {
					t.Errorf("event %v", events[0])
				}
			case Datadog:
				if events[2]["status"] != "ok" {
					t.Errorf("event %v", events[2])
				}
			case HTTP:
				schema := readSchema(t)
				for index, event := range events {
					if problems := schema.check(encode(event)); len(problems) > 0 {
						t.Error(problems)
					}
					if event["activity_id"] != float64(index+1) || event["class_uid"] != float64(classDetection) {
						t.Errorf("event %d = %v", index, event)
					}
				}
			}
			world.run()
			if more := world.system.got(); len(more) != len(requests) && len(more) != 0 {
				t.Errorf("the signals came twice: %d requests", len(more))
			}
			if item := world.connection(quiet); item.SignalPosition == 0 || !item.DeliveredAt.IsZero() {
				t.Errorf("the connection without signals = %+v", item)
			}
		})
	}
}

func TestSignalsWaitForTheTarget(t *testing.T) {
	works := false
	world := newWorld(t, func(w http.ResponseWriter, _ request) {
		if !works {
			w.WriteHeader(http.StatusInternalServerError)
		}
	})
	world.scan("prod", problem("shop/old", domain.SeverityHigh))
	id := world.add(HTTP, "", Config{Signals: true, URL: world.system.URL + "/"})
	world.attack("dana")
	world.run()
	if item := world.connection(id); item.Attempts != 1 || item.Problem == "" {
		t.Fatalf("connection = %+v", item)
	}
	works = true
	if err := world.Store.Write(t.Context(), func(tx *store.Tx) error { return tx.RetryConnection(id) }); err != nil {
		t.Fatal(err)
	}
	world.run()
	if item := world.connection(id); item.Attempts != 0 || item.DeliveredAt.IsZero() {
		t.Errorf("connection = %+v", item)
	}
}
