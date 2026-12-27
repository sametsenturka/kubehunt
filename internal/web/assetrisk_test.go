package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/store"
)

type riskList struct {
	Data []riskResult `json:"data"`
	Next string       `json:"next_cursor"`
}

func readRisks(t *testing.T, client *person, parameters string) (answer riskList) {
	t.Helper()
	response := client.get(apiPrefix + "asset-risk?limit=1000" + parameters)
	if err := json.Unmarshal(response.Body.Bytes(), &answer); err != nil || response.Code != http.StatusOK {
		t.Fatal(response.Code, response.Body, err)
	}
	return answer
}

func TestAssetRiskMatchesTheFindings(t *testing.T) {
	console, people := newAccounts(t, everyone)
	console.history(t, 6, &shop{name: "production", seed: 1}, &shop{name: "staging", seed: 40})
	for _, name := range []string{"admin", "scoped"} {
		person := people[name]
		person.enter(t)
		assets, counted := readRisks(t, person, "&cluster=production").Data, 0
		last := 101
		for _, asset := range assets {
			if asset.Score > last || asset.Cluster != "production" {
				t.Errorf("%s: %s is at the wrong place", name, asset.Object)
			}
			last = asset.Score
			if name == "scoped" && asset.Namespace != "checkout" && asset.Object != "Namespace/checkout" {
				t.Errorf("the scoped person sees %s", asset.Object)
			}
			if asset.Findings == 0 || counted > 25 {
				continue
			}
			counted++
			query := url.Values{"q": {`-state:resolved -muted:yes asset:"` + asset.Object + `"`}, "cluster": {"production"}, "limit": {"1000"}}
			var list struct {
				Data []struct{} `json:"data"`
			}
			if err := json.Unmarshal(person.get(apiPrefix+"findings?"+query.Encode()).Body.Bytes(), &list); err != nil || len(list.Data) != asset.Findings {
				t.Errorf("%s: %s counts %d findings, and the list has %d: %v", name, asset.Object, asset.Findings, len(list.Data), err)
			}
			if page := person.get(fmt.Sprint("/asset-risk?group=all&open=", asset.ID)); page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "What makes the score") || strings.Contains(page.Body.String(), "Last 30 days</h3>") != (name == "admin") {
				t.Errorf("the panel of %s = %d", asset.Object, page.Code)
			}
		}
		if counted < 10 {
			t.Errorf("%s sees only %d assets with findings", name, counted)
		}
	}
	hidden := readRisks(t, people["admin"], "&namespace=payments").Data[0]
	for _, path := range []string{fmt.Sprint("/asset-risk?open=", hidden.ID), fmt.Sprint(apiPrefix, "asset-risk/", hidden.ID), "/asset-risk?open=x"} {
		if answer := people["scoped"].get(path); answer.Code != http.StatusNotFound {
			t.Errorf("%s = %d for a person without access", path, answer.Code)
		}
	}
	if answer := people["admin"].get(apiPrefix + "asset-risk?band=huge"); answer.Code != http.StatusBadRequest {
		t.Errorf("an unknown band = %d", answer.Code)
	}
}

func TestPeopleDecideWhichAssetsAreCritical(t *testing.T) {
	console, people := newAccounts(t, everyone)
	console.history(t, 2, &shop{name: "production", seed: 1})
	analyst := people["analyst"]
	analyst.enter(t)
	suggested := readRisks(t, analyst, "&importance=suggested").Data
	if len(suggested) == 0 {
		t.Fatal("nothing is suggested")
	}
	asset := suggested[0]
	count := func(query string) int {
		t.Helper()
		items, _, err := console.database.Findings(t.Context(), store.FindingQuery{Query: mustParse(query), Access: store.Everything, Now: console.now()}, store.Page{Limit: 1000})
		if err != nil {
			t.Fatal(err)
		}
		return len(items)
	}
	if asset.Critical || count("critical_asset:true") != 0 {
		t.Error("a suggestion is already a decision")
	}
	admin := people["admin"]
	admin.enter(t)
	if answer := admin.post("/automation", url.Values{"kind": {"tag"}, "name": {"Critical"}, "q": {"critical_asset:true"}, "tags": {"crown"}}); answer.Code != http.StatusSeeOther {
		t.Fatal(answer.Code, answer.Body)
	}
	decide := func(decision string) {
		t.Helper()
		current := readRisk(t, analyst, asset.ID)
		answer := analyst.post(fmt.Sprintf("/asset-risk/%d/decision", asset.ID), url.Values{"version": {fmt.Sprint(current.Version)}, "decision": {decision}, "note": {"The shop needs it."}, "return": {"/asset-risk"}})
		if answer.Code != http.StatusSeeOther {
			t.Fatal(answer.Code, answer.Body)
		}
	}
	decide(store.MarkCritical)
	marked := readRisk(t, analyst, asset.ID)
	if !marked.Critical || marked.Suggested || marked.MarkActor != "analyst" || marked.Score < asset.Score || marked.Bonus == nil || *marked.Bonus <= 0 {
		t.Errorf("after the decision: %+v", marked)
	}
	if critical := count("critical_asset:true"); critical != count(`asset:"`+asset.Object+`"`) || count("critical_asset:true -state:resolved") != count("tag:crown -state:resolved") {
		t.Errorf("%d findings are on a critical asset, %d are on this one, and the rule found %d", critical, count(`asset:"`+asset.Object+`"`), count("tag:crown"))
	}
	if answer := analyst.post(fmt.Sprintf("/asset-risk/%d/decision", asset.ID), url.Values{"version": {"1"}, "decision": {""}}); answer.Code != http.StatusConflict {
		t.Errorf("an old version = %d", answer.Code)
	}
	if answer := analyst.post(fmt.Sprintf("/asset-risk/%d/decision", asset.ID), url.Values{"version": {"2"}, "decision": {"maybe"}}); answer.Code != http.StatusBadRequest {
		t.Errorf("an unknown decision = %d", answer.Code)
	}
	decide(store.MarkRejected)
	runScanSynchronously(console.targets[0])
	for _, item := range readRisks(t, analyst, "&importance=suggested").Data {
		if item.ID == asset.ID {
			t.Error("a rejected suggestion comes back after a scan")
		}
	}
	if count("critical_asset:yes") != 0 {
		t.Error("the findings still count as critical")
	}
}

func readRisk(t *testing.T, client *person, id int64) (answer riskResult) {
	t.Helper()
	response := client.get(fmt.Sprint(apiPrefix, "asset-risk/", id))
	if err := json.Unmarshal(response.Body.Bytes(), &answer); err != nil || response.Code != http.StatusOK {
		t.Fatal(response.Code, response.Body, err)
	}
	return answer
}

func TestRiskTrend(t *testing.T) {
	now := time.Date(2026, 5, 31, 12, 0, 0, 0, time.UTC)
	day := func(before int) time.Time { return now.Truncate(24*time.Hour).AddDate(0, 0, -before) }
	trend := newRiskTrend([]store.EntityScore{{Day: day(40), Score: 20, Model: "v1"}, {Day: day(10), Score: 50, Model: "v1"}, {Day: day(3), Score: 45, Model: "v2"}}, now)
	if len(trend.Points) != riskDays || *trend.Points[0] != 20 || *trend.Points[riskDays-11] != 50 || *trend.Points[riskDays-1] != 45 || *trend.change() != 25 {
		t.Errorf("%+v", trend)
	}
	for step, note := range trend.Notes {
		if (note != "") != (step == riskDays-4) {
			t.Errorf("day %d has the note %q", step, note)
		}
	}
	if young := newRiskTrend([]store.EntityScore{{Day: day(1), Score: 5, Model: "v1"}}, now); young.Known != 2 || young.change() != nil {
		t.Errorf("%+v", young)
	}
}
