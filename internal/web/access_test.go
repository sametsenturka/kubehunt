package web

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// everyone has one person for each kind of access.
var everyone = map[string]store.Binding{
	"admin":   {Role: store.RoleAdmin},
	"analyst": {Role: store.RoleAnalyst},
	"viewer":  {Role: store.RoleViewer},
	"scoped":  {Role: store.RoleAnalyst, Namespaces: []string{"checkout"}},
}

// allowed is the role table of the standard, written down a second time on
// purpose.
var allowed = map[auth.Permission][]string{
	auth.View:       {"admin", "analyst", "viewer", "scoped"},
	auth.Triage:     {"admin", "analyst", "scoped"},
	auth.Report:     {"admin", "analyst", "scoped"},
	auth.Scan:       {"admin", "analyst"},
	auth.Configure:  {"admin"},
	auth.Administer: {"admin"},
	auth.Audit:      {"admin"},
	auth.Ingest:     {"admin"},
}

// address fills the parameters of a route with a record that does not exist.
func address(pattern string) string {
	return strings.NewReplacer("{$}", "", "{id}", "999", "{widget}", "w1").Replace(pattern)
}

func TestEveryRouteWithEveryRole(t *testing.T) {
	console, people := newAccounts(t, everyone)
	nobody := &person{console: console}
	for _, route := range console.routes {
		path := address(route.pattern)
		if route.permission == "" {
			t.Errorf("%s has no permission", route.pattern)
		}
		if route.permission == auth.Public {
			continue
		}
		if answer := nobody.json(route.method, path, "{}"); answer.Code != http.StatusUnauthorized {
			t.Errorf("%s %s without a session = %d", route.method, path, answer.Code)
		}
		if route.permission == auth.SignedIn {
			continue
		}
		names, known := allowed[route.permission]
		if !known {
			t.Errorf("%s needs the unknown permission %q", route.pattern, route.permission)
		}
		for name, person := range people {
			// A wrong token stops a write after the role check, so nothing changes.
			visitor := *person
			if route.method != http.MethodGet {
				visitor.csrf = "wrong"
			}
			answer := visitor.json(route.method, path, "{}")
			refused := strings.Contains(answer.Body.String(), "Your role does not allow this")
			if refused == slices.Contains(names, name) || refused && answer.Code != http.StatusForbidden {
				t.Errorf("%s %s as %s = %d, refused %v", route.method, path, name, answer.Code, refused)
			}
			if route.method != http.MethodGet && !refused && answer.Code != http.StatusForbidden {
				t.Errorf("%s %s accepts a wrong token: %d", route.method, path, answer.Code)
			}
		}
	}
	events, err := console.database.AuditEvents(t.Context(), store.AuditFilter{Outcomes: []string{store.OutcomeDenied}, Limit: 1})
	if err != nil || len(events) != 1 || events[0].Action != "access.denied" {
		t.Errorf("refused requests are not in the audit records: %+v %v", events, err)
	}
}

func TestWritesFromAnotherSiteAreRefused(t *testing.T) {
	console, people := newAccounts(t, everyone)
	for _, route := range console.routes {
		if route.method == http.MethodGet || route.permission == auth.Public {
			continue
		}
		if answer := people["admin"].json(route.method, address(route.pattern), "{}", "Origin", "https://evil.example", "Sec-Fetch-Site", "cross-site"); answer.Code != http.StatusForbidden {
			t.Errorf("%s %s = %d", route.method, route.pattern, answer.Code)
		}
	}
}

// TestScopedPersonSeesOnlyTheirNamespace reads everything that a person with one
// namespace can open. The names of the other namespaces must not be there.
func TestScopedPersonSeesOnlyTheirNamespace(t *testing.T) {
	console, people := newAccounts(t, everyone)
	console.history(t, 6, &shop{name: "production", seed: 1})
	for _, person := range people {
		person.enter(t)
	}
	ids := map[string]string{}
	for _, namespace := range []string{"checkout", "payments"} {
		items, _, err := console.database.Findings(t.Context(), store.FindingQuery{Access: store.Access{Grants: []store.Grant{{Namespaces: []string{namespace}}}}, Now: console.now()}, store.Page{Sort: "risk", Limit: 1})
		if err != nil || len(items) != 1 {
			t.Fatal(items, err)
		}
		ids[namespace] = items[0].ID
	}
	paths := []string{
		"/findings?q=payments", "/findings?q=namespace:payments", "/findings?q=-namespace:checkout", "/findings?as=table&by=namespace", "/findings?as=treemap&by=object",
		"/findings?open=" + ids["checkout"], "/findings?open=" + ids["payments"],
		"/findings/suggest?field=namespace&prefix=pay", "/findings/suggest?field=object", "/catalog/suggest?field=namespace", "/catalog/suggest?field=team", "/catalog?as=treemap&by=namespace", "/catalog?q=-namespace:checkout", apiPrefix + "assets?limit=1000", "/images?q=-namespace:checkout", "/images?q=workload:web", "/images/1", "/images/2", "/images/3", "/packages/package?type=Debian&name=openssl", "/packages/package?type=Alpine&name=openssl", apiPrefix + "images?limit=1000", apiPrefix + "packages/places?type=Debian&name=openssl", "/search.json?q=pay", "/search.json?q=web",
		apiPrefix + "findings?limit=1000&q=", apiPrefix + "findings/" + ids["checkout"], apiPrefix + "findings/" + ids["payments"],
		apiPrefix + "analytics?metric=open&by=namespace", apiPrefix + "analytics?metric=open&by=object&by=team", apiPrefix + "changes?namespace=payments", apiPrefix + "changes?limit=1000",
		"/changes?namespace=payments", "/scans/1", "/scans/6", "/scans/compare?from=1&to=6", "/network?focus=Deployment/payments/web",
	}
	for _, slug := range []string{"executive", "operations", "posture", "vulnerabilities", "identity", "health"} {
		paths = append(paths, "/dashboards/"+slug, "/dashboards/"+slug+"?namespace=payments")
	}
	for _, route := range console.routes {
		if route.method == http.MethodGet && route.permission != auth.Public && !strings.Contains(route.pattern, "{id}") {
			paths = append(paths, address(route.pattern))
		}
	}
	others := []string{"payments", "platform", "monitoring", "finance"}
	seen := 0
	for _, path := range paths {
		answer := people["scoped"].get(path)
		body := answer.Body.String()
		if answer.Code >= 500 {
			t.Errorf("%s = %d", path, answer.Code)
		}
		if strings.Contains(body, "checkout") {
			seen++
		}
		// The Navigator names this field, and one namespace is part of the word.
		body = strings.ReplaceAll(body, `"platforms"`, "")
		// Cloud platform is a fixed field label on FindingSchema, not a namespace name.
		body = strings.ReplaceAll(body, "cloud_platform", "")
		body = strings.ReplaceAll(body, "The managed platform of the cluster, such as eks.", "")
		body = strings.ReplaceAll(body, "Cloud platform", "")
		// The person typed these words, so the page can repeat them.
		if parsed, err := url.Parse(path); err == nil {
			for _, values := range parsed.Query() {
				for _, value := range values {
					for _, form := range []string{value, url.QueryEscape(url.QueryEscape(value)), url.QueryEscape(value), url.PathEscape(value)} {
						if len(form) > 3 {
							body = strings.ReplaceAll(body, form, "")
						}
					}
				}
			}
		}
		for _, other := range others {
			if index := strings.Index(body, other); index >= 0 {
				t.Errorf("%s shows %q: …%s…", path, other, body[max(0, index-120):min(len(body), index+80)])
				break
			}
		}
	}
	if seen < 15 {
		t.Errorf("only %d answers show the namespace of the person", seen)
	}
	for _, path := range []string{"/findings?open=" + ids["payments"], apiPrefix + "findings/" + ids["payments"]} {
		if hidden, missing := people["scoped"].get(path), people["scoped"].get(strings.Replace(path, ids["payments"], strings.Repeat("0", 24), 1)); hidden.Code != missing.Code {
			t.Errorf("a hidden finding (%d) looks different from a missing one (%d)", hidden.Code, missing.Code)
		}
	}
}

func TestSessionsEnd(t *testing.T) {
	console, people := newAccounts(t, everyone)
	start := time.Now()
	now := start
	console.database.Now = func() time.Time { return now }
	viewer := people["viewer"]
	viewer.enter(t)
	works := func() bool { return viewer.get("/findings").Code == http.StatusOK }
	for now = start; now.Sub(start) < 7*time.Hour+50*time.Minute; now = now.Add(25 * time.Minute) {
		if !works() {
			t.Fatalf("an active session ended after %v", now.Sub(start))
		}
	}
	if now = start.Add(8*time.Hour + time.Minute); works() {
		t.Error("a session lasts longer than 8 hours")
	}
	viewer.enter(t)
	if now = now.Add(20 * time.Minute); !works() {
		t.Fatal("an idle session ended too early")
	}
	now = now.Add(20 * time.Minute)
	if viewer.send(http.MethodGet, "/status.json", "", "", background, "1").Code != http.StatusOK {
		t.Fatal("a background request does not work")
	}
	if now = now.Add(11 * time.Minute); works() {
		t.Error("requests that the page sends by itself keep a session alive")
	}
	viewer.enter(t)
	if answer := viewer.post("/logout", nil); answer.Code != http.StatusSeeOther || works() {
		t.Error("the session works after the sign-out")
	}
}

func TestPasswordSignIn(t *testing.T) {
	console, _ := newAccounts(t, everyone)
	page := get(t, console.handler, "/login?next=/findings")
	cookie := page.Result().Cookies()[0]
	if !cookie.Secure || !cookie.HttpOnly || cookie.Path != "/" || !strings.HasPrefix(cookie.Name, "__Host-") {
		t.Errorf("cookie = %+v", cookie)
	}
	try := func(name, password, next string) *http.Response {
		visitor := &person{console: console}
		form := url.Values{"csrf_token": {cookie.Value}, "username": {name}, "password": {password}, "next": {next}}
		return visitor.send(http.MethodPost, "/login", "application/x-www-form-urlencoded", form.Encode(), "Cookie", cookie.Name+"="+cookie.Value).Result()
	}
	for _, next := range []string{"https://evil.example/", "//evil.example", `/\evil.example`} {
		if answer := try("viewer", testPassword, next); answer.StatusCode != http.StatusSeeOther || answer.Header.Get("Location") != "/" {
			t.Errorf("next=%s goes to %q", next, answer.Header.Get("Location"))
		}
	}
	answer := try("viewer", testPassword, "/findings?q=risk:>50")
	if answer.StatusCode != http.StatusSeeOther || !strings.HasPrefix(answer.Header.Get("Location"), "/findings?q=") {
		t.Fatalf("sign-in = %d %s", answer.StatusCode, answer.Header.Get("Location"))
	}
	unknown, wrong := try("nobody", testPassword, ""), try("viewer", "wrong", "")
	if unknown.StatusCode != http.StatusUnauthorized || wrong.StatusCode != http.StatusUnauthorized {
		t.Errorf("unknown name %d, wrong password %d", unknown.StatusCode, wrong.StatusCode)
	}
	for range 10 {
		answer = try("viewer", "wrong", "")
	}
	if answer.StatusCode != http.StatusTooManyRequests || answer.Header.Get("Retry-After") == "" {
		t.Errorf("the tenth wrong password = %d", answer.StatusCode)
	}
	events, err := console.database.AuditEvents(t.Context(), store.AuditFilter{Actions: []string{"session.login"}, Limit: 100})
	outcomes := map[string]int{}
	for _, event := range events {
		outcomes[event.Outcome]++
	}
	if err != nil || outcomes[store.OutcomeSuccess] != 4 || outcomes[store.OutcomeFailure] < 3 {
		t.Errorf("audit = %v %v", outcomes, err)
	}
}

func TestConsoleIsNeverOpenByAccident(t *testing.T) {
	for _, options := range []Options{
		{Listen: "0.0.0.0:8080"}, {Listen: ":8080"}, {Listen: "localhost:8080"}, {Listen: "192.168.1.5:8080"}, {Listen: "[::]:8080"},
		{Listen: "0.0.0.0:8080", Certificate: "a", Key: "b"},
		{Listen: "0.0.0.0:8080", SignIn: true},
		{Listen: "0.0.0.0:8080", SignIn: true, Certificate: "a"},
		{Listen: "127.0.0.1:8080", SignIn: true, ExternalURL: "http://kubehunt.example.com"},
	} {
		if validateListen(options) == nil {
			t.Errorf("%+v was accepted", options)
		}
	}
	for _, options := range []Options{{Listen: "127.0.0.1:8080"}, {Listen: "[::1]:0"}, {Listen: "0.0.0.0:443", SignIn: true, Certificate: "a", Key: "b", ExternalURL: "https://kubehunt.example.com"}} {
		if err := validateListen(options); err != nil {
			t.Error(err)
		}
	}
	console, _ := newAccounts(t, map[string]store.Binding{"admin": {Role: store.RoleAdmin}})
	console.signIn, console.localOnly = nil, true
	if answer := get(t, console.handler, "http://evil.example/findings"); answer.Code != http.StatusMisdirectedRequest {
		t.Errorf("a foreign host name = %d", answer.Code)
	}
}
