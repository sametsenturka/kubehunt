package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/sametsenturka/kubehunt/internal/store"
)

const ownersTable = "cluster,namespace,kind,name,team,environment,criticality\n,shop,,,store,production,\n,nowhere,,,nobody,,\n"

func readAssets(t *testing.T, person *person, query string) []assetResult {
	t.Helper()
	var page struct {
		Data []assetResult `json:"data"`
	}
	answer := person.get(apiPrefix + "assets?limit=1000&" + query)
	if err := json.Unmarshal(answer.Body.Bytes(), &page); err != nil || answer.Code != http.StatusOK {
		t.Fatalf("%s = %d %s", query, answer.Code, answer.Body)
	}
	return page.Data
}

func (person *person) upload(name, content string) *httptest.ResponseRecorder {
	body := "--x\r\nContent-Disposition: form-data; name=\"csrf_token\"\r\n\r\n" + person.csrf + "\r\n--x\r\nContent-Disposition: form-data; name=\"file\"; filename=\"" + name + "\"\r\n\r\n" + content + "\r\n--x--\r\n"
	return person.send(http.MethodPost, ownersPath, "multipart/form-data; boundary=x", body)
}

func TestCatalogShowsOnlyWhatAPersonCanSee(t *testing.T) {
	console, people := newAccounts(t, everyone)
	console.history(t, 6, &shop{name: "production", seed: 1})
	admin, scoped := people["admin"], people["scoped"]
	admin.enter(t)
	scoped.enter(t)
	all, visible := readAssets(t, admin, ""), readAssets(t, scoped, "")
	expected := 0
	for _, asset := range all {
		if asset.Namespace == "checkout" || asset.Object == "Namespace/checkout" {
			expected++
		}
	}
	if len(visible) != expected || expected < 5 || expected == len(all) {
		t.Errorf("the person sees %d assets of %d, not %d", len(visible), len(all), expected)
	}
	// The page counts nothing that it hides.
	if page := scoped.get("/catalog").Body.String(); !strings.Contains(page, plural(expected, "asset")) || strings.Contains(page, plural(len(all), "asset")) {
		t.Error("the page has the wrong count")
	}
	hidden := readAssets(t, admin, "q=namespace:payments")[0]
	for _, path := range []string{fmt.Sprint("/catalog/", hidden.ID), fmt.Sprint(apiPrefix, "assets/", hidden.ID)} {
		if answer := scoped.get(path); answer.Code != http.StatusNotFound {
			t.Errorf("%s = %d", path, answer.Code)
		}
	}
	if answer := scoped.post(fmt.Sprint("/catalog/", hidden.ID, "/owner"), url.Values{"version": {"1"}, "team": {"mine"}}); answer.Code != http.StatusNotFound {
		t.Errorf("a hidden asset gets an owner: %d", answer.Code)
	}
	for _, asset := range visible {
		page := scoped.get(fmt.Sprint("/catalog/", asset.ID))
		body := page.Body.String()
		if page.Code != http.StatusOK || strings.Contains(body, "Controls that fail here") || strings.Contains(body, "ClusterRole/") {
			t.Errorf("%s = %d", asset.Object, page.Code)
		}
	}
}

func TestPeopleChooseOwners(t *testing.T) {
	console, people := newAccounts(t, everyone)
	console.history(t, 6, &shop{name: "staging", seed: 1})
	analyst := people["analyst"]
	analyst.enter(t)
	free := readAssets(t, analyst, "q="+url.QueryEscape("team:none kind:Deployment"))
	if len(free) == 0 || free[0].Namespace != "monitoring" {
		t.Fatalf("%+v", free)
	}
	path := fmt.Sprint("/catalog/", free[0].ID)
	if body := analyst.get(path).Body.String(); !strings.Contains(body, "belong to platform") {
		t.Error("the page suggests no team")
	}
	if body := analyst.get("/teams").Body.String(); !strings.Contains(body, free[0].Object) {
		t.Error("the teams page does not list the workload")
	}
	owner := func(version, team string) int {
		return analyst.post(path+"/owner", url.Values{"version": {version}, "team": {team}, "note": {"Asked them"}}).Code
	}
	if code := owner("1", "watchers"); code != http.StatusSeeOther {
		t.Fatalf("%d", code)
	}
	if code := owner("1", "others"); code != http.StatusConflict {
		t.Errorf("an old page changes the owner: %d", code)
	}
	changed := readAssets(t, analyst, "q=team:watchers+kind:Deployment")
	if len(changed) != 1 || changed[0].TeamSource != "manual" || changed[0].OwnerActor != "analyst" {
		t.Errorf("%+v", changed)
	}
	// Findings and the image of the workload follow at once.
	if count, err := console.database.CountFindings(t.Context(), store.FindingQuery{Query: openFindings.Where("team", "watchers"), Access: store.Everything, Now: console.now()}); err != nil || count == 0 {
		t.Errorf("%d findings follow, %v", count, err)
	}
	if images := readAssets(t, analyst, "q=team:watchers+kind:Image"); len(images) != 1 || images[0].TeamSource != "its workload" {
		t.Errorf("%+v", images)
	}
	if code := owner("2", ""); code != http.StatusSeeOther || len(readAssets(t, analyst, "q=team:watchers")) != 0 {
		t.Errorf("the choice stays: %d", code)
	}
	for _, team := range []string{strings.Repeat("x", 129), "a\nb"} {
		if code := owner("3", team); code != http.StatusBadRequest {
			t.Errorf("%q = %d", team, code)
		}
	}
	people["viewer"].enter(t)
	if answer := people["viewer"].post(path+"/owner", url.Values{"version": {"3"}, "team": {"x"}}); answer.Code != http.StatusForbidden {
		t.Errorf("a viewer sets an owner: %d", answer.Code)
	}
}

func TestOwnershipTables(t *testing.T) {
	console, people := newAccounts(t, everyone)
	console.history(t, 6, &shop{name: "staging", seed: 1})
	admin := people["admin"]
	admin.enter(t)
	unowned := func() int { return len(readAssets(t, admin, "q=team:none+namespace:monitoring")) }
	before := unowned()
	wrong := admin.upload("wrong.csv", "namespace,kind,team\nmonitoring,,watchers\nmonitoring,Pet,watchers\n")
	if body := wrong.Body.String(); wrong.Code != http.StatusUnprocessableEntity || !strings.Contains(body, "wrong.csv has 1 problem") || !strings.Contains(body, `<td class="number">3</td>`) {
		t.Errorf("%d %s", wrong.Code, body)
	}
	if tables, err := console.database.OwnershipTables(t.Context()); err != nil || len(tables) != 0 || unowned() != before {
		t.Errorf("a wrong file changes something: %v %v", tables, err)
	}
	answer := admin.upload(`C:\files\<b>owners.csv`, "namespace,team\nmonitoring,watchers\nnowhere,ghosts\n")
	place := answer.Header().Get("Location")
	if answer.Code != http.StatusSeeOther {
		t.Fatalf("%d %s", answer.Code, answer.Body)
	}
	preview := admin.get(place).Body.String()
	if !strings.Contains(preview, "namespace nowhere") || !strings.Contains(preview, "&lt;b&gt;owners.csv") || !strings.Contains(preview, "watchers") {
		t.Errorf("the preview: %s", preview)
	}
	if unowned() != before {
		t.Error("the preview changes owners")
	}
	if answer := admin.post(place+"/apply", nil); answer.Code != http.StatusSeeOther {
		t.Fatalf("%d %s", answer.Code, answer.Body)
	}
	if unowned() != 0 || len(readAssets(t, admin, "q=owner_source:table+team:watchers")) == 0 || !strings.Contains(admin.get(ownersPath).Body.String(), "is active, with 2 rows") {
		t.Errorf("%d assets have no owner", unowned())
	}
	if file := admin.get(place + "/file"); !strings.Contains(file.Body.String(), "nowhere,ghosts") || file.Header().Get("Content-Disposition") == "" {
		t.Errorf("the download is %q", file.Body)
	}
	if answer := admin.post(ownersPath+"/remove", nil); answer.Code != http.StatusSeeOther || unowned() != before {
		t.Errorf("%d, %d assets have no owner", answer.Code, unowned())
	}
	if page := admin.get(place).Body.String(); !strings.Contains(page, "was active before") {
		t.Error("an earlier table cannot come back")
	}
	if answer := people["analyst"].upload("x.csv", ownersTable); answer.Code != http.StatusForbidden && answer.Code != http.StatusUnauthorized {
		t.Errorf("an analyst uploads a table: %d", answer.Code)
	}
}

func TestCatalogPages(t *testing.T) {
	console, people := newAccounts(t, everyone)
	console.history(t, 6, &shop{name: "production", seed: 1}, &shop{name: "staging", seed: 2})
	admin := people["admin"]
	admin.enter(t)
	for path, text := range map[string]string{
		"/catalog?q=tem:x": "Did you mean", "/catalog?q=team:x": "No assets match", "/catalog?as=treemap&by=namespace": "average risk score",
		"/catalog?group=images&sort=name&dir=up": "Image/checkout", "/catalog?q=exposed:yes&cluster=production": "Deployment/", "/catalog/suggest?field=team": `"none"`, "/findings/suggest?field=team": `"none"`, "/teams": "Fixed on time",
	} {
		if answer := admin.get(path); answer.Code != http.StatusOK || !strings.Contains(answer.Body.String(), text) {
			t.Errorf("%s = %d without %q", path, answer.Code, text)
		}
	}
	for _, path := range []string{"/catalog?group=pets", "/catalog/suggest?field=pets", "/catalog/999999", "/catalog/x"} {
		if answer := admin.get(path); answer.Code != http.StatusNotFound && answer.Code != http.StatusBadRequest {
			t.Errorf("%s = %d", path, answer.Code)
		}
	}
	if answer := people["scoped"]; answer != nil {
		answer.enter(t)
		if widget := answer.get("/teams/widgets/unowned"); widget.Code != http.StatusForbidden {
			t.Errorf("a scoped person gets numbers about the whole cluster: %d", widget.Code)
		}
	}
}
