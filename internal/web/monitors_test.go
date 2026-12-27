package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/store"
)

func TestMonitorFromFormToMessage(t *testing.T) {
	console, people := newAccounts(t, everyone)
	console.exampleMonitors(t)
	console.history(t, 6, &shop{name: "production", seed: 1})
	admin, viewer := people["admin"], people["viewer"]
	form := url.Values{"kind": {"threshold"}, "name": {"Critical <findings>"}, "q": {"severity:critical"}, "metric": {"open"}, "alarm": {"1"}, "max_age": {"7"}, "channel": {"1"}, "owner": {"admin"}}

	before, err := console.database.Monitors(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	preview := admin.post("/monitors/preview", form)
	for _, text := range []string{"Alarm", "Critical &lt;findings&gt;", "<svg"} {
		if !strings.Contains(preview.Body.String(), text) {
			t.Errorf("the preview does not show %q", text)
		}
	}
	if after, err := console.database.Monitors(t.Context()); err != nil || len(after) != len(before) {
		t.Errorf("the preview stored a monitor: %d %v", len(after), err)
	}
	wrong := url.Values{"kind": {"threshold"}, "name": {"Keep me"}, "q": {"severty:critical"}, "metric": {"open"}, "alarm": {"many"}}
	if body := admin.post("/monitors/preview", wrong).Body.String(); !strings.Contains(body, "not a number") || !strings.Contains(body, "Keep me") {
		t.Error("the form loses what was written, or does not say what is wrong")
	}

	answer := admin.post("/monitors", form)
	place, _, _ := strings.Cut(answer.Header().Get("Location"), "?")
	if answer.Code != http.StatusSeeOther || place != "/monitors/7" {
		t.Fatal(answer.Code, place, answer.Body)
	}
	page := viewer.get(place).Body.String()
	if !strings.Contains(page, "state-strip") || !strings.Contains(page, "Critical &lt;findings&gt;") || strings.Contains(page, place+"/mute") {
		t.Error("the viewer sees no state, or an action that is refused")
	}
	for _, path := range []string{"/monitors", "/monitors?state=alarm", "/monitors/1", "/monitors/2", "/monitors/3", "/monitors/4", "/monitors/5", "/monitors/6", "/monitors/quality", "/downtimes", "/downtimes?monitor=1"} {
		if answer := viewer.get(path); answer.Code != http.StatusOK {
			t.Errorf("%s = %d", path, answer.Code)
		}
		if answer := people["scoped"].get(path); answer.Code != http.StatusForbidden {
			t.Errorf("%s shows numbers of other teams: %d", path, answer.Code)
		}
	}
	for _, path := range []string{"/monitors/new", "/monitors/new?kind=new", "/monitors/new?kind=scan", place + "/edit", "/monitors/5/edit"} {
		if answer := admin.get(path); answer.Code != http.StatusOK {
			t.Errorf("%s = %d", path, answer.Code)
		}
	}
	if body := viewer.get("/monitors/quality").Body.String(); !strings.Contains(body, "Production scans") {
		t.Error("the monitor without a channel is missing")
	}

	// Two people change the monitor. The second one must see the first change.
	form.Set("version", "1")
	if answer := admin.post(place, form); answer.Code != http.StatusSeeOther {
		t.Fatal(answer.Code, answer.Body)
	}
	if answer := admin.post(place, form); answer.Code != http.StatusConflict {
		t.Errorf("a lost update = %d", answer.Code)
	}
	admin.post(place+"/mute", url.Values{"muted": {"yes"}})
	if body := viewer.get("/monitors").Body.String(); !strings.Contains(body, "Muted") {
		t.Error("the list does not show the muted monitor")
	}
}

func TestChannelPagesKeepSecretsOut(t *testing.T) {
	console, people := newAccounts(t, everyone)
	admin := people["admin"]
	secret := "https://hooks.slack.com/services/T0/B0/very-secret"
	answer := admin.post("/settings/channels", url.Values{"kind": {"slack"}, "name": {"Slack"}, "url": {secret}})
	if answer.Code != http.StatusOK || !strings.Contains(answer.Body.String(), "env:") {
		t.Errorf("a secret in the form = %d", answer.Code)
	}
	if channels, err := console.database.Channels(t.Context()); err != nil || len(channels) != 0 {
		t.Fatal("the secret is stored", err)
	}
	t.Setenv("KUBEHUNT_SLACK_URL", secret)
	if answer := admin.post("/settings/channels", url.Values{"kind": {"slack"}, "name": {"Slack"}, "url": {"env:KUBEHUNT_SLACK_URL"}}); answer.Code != http.StatusSeeOther {
		t.Fatal(answer.Code, answer.Body)
	}
	if answer := admin.post("/settings/channels", url.Values{"kind": {"slack"}, "name": {"SLACK"}, "url": {"env:KUBEHUNT_SLACK_URL"}}); !strings.Contains(answer.Body.String(), "already a channel") {
		t.Error("two channels have the same name")
	}
	for _, path := range []string{"/settings/channels", "/settings/channels/1", "/settings/channels/new?kind=email", "/settings/channels/new?kind=webhook"} {
		answer := admin.get(path)
		if answer.Code != http.StatusOK || strings.Contains(answer.Body.String(), secret) {
			t.Errorf("%s = %d, or it shows the secret", path, answer.Code)
		}
	}
	console.deliver(t)
	admin.post("/settings/channels/1/test", nil)
	console.deliver(t)
	if body := admin.get("/settings/channels").Body.String(); !strings.Contains(body, "404 Not Found") || !strings.Contains(body, "/monitors/messages/1/retry") {
		t.Error("the undeliverable message is missing")
	}
	admin.post("/monitors/messages/1/retry", nil)
	items, err := console.database.Notifications(t.Context(), store.NotificationFilter{Limit: 5})
	if err != nil || len(items) != 1 || items[0].Status != store.NotificationQueued || items[0].Attempts != 0 {
		t.Errorf("after the retry = %+v %v", items, err)
	}
	if answer := admin.post("/monitors/messages/1/retry", nil); answer.Code < 400 {
		t.Error("a waiting message is queued a second time")
	}
}

func TestDowntimePages(t *testing.T) {
	console, people := newAccounts(t, everyone)
	console.exampleMonitors(t)
	console.history(t, 2, &shop{name: "production", seed: 1})
	admin := people["admin"]
	now := console.now()
	send := func(scope string, from, to time.Duration) int {
		return admin.post("/downtimes", url.Values{"name": {"Upgrade"}, "scope": {scope}, "timezone": {"UTC"}, "starts": {now.Add(from).UTC().Format(localMinute)}, "ends": {now.Add(to).UTC().Format(localMinute)}}).Code
	}
	if send("monitor:1", -time.Hour, time.Hour) != http.StatusSeeOther {
		t.Fatal("the downtime is refused")
	}
	if send("all", 2*time.Hour, time.Hour) != http.StatusBadRequest || send("planet:1", 0, time.Hour) != http.StatusBadRequest {
		t.Error("a downtime that makes no sense is accepted")
	}
	if body := people["viewer"].get("/monitors").Body.String(); strings.Count(body, "In a downtime") != 1 {
		t.Error("the list does not show the downtime")
	}
	if body := people["viewer"].get("/downtimes").Body.String(); !strings.Contains(body, "Monitor New exploited") || strings.Contains(body, "/downtimes/1/delete") {
		t.Error("the page of downtimes is wrong")
	}
}
