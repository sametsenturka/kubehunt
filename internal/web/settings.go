package web

import (
	"bytes"
	"cmp"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/analytics"
	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/chart"
	"github.com/sametsenturka/kubehunt/internal/dashboard"
	"github.com/sametsenturka/kubehunt/internal/schedule"
	"github.com/sametsenturka/kubehunt/internal/store"
)

const (
	defaultKeyDays = 90
	maximumKeyDays = 365
	unusedKeyDays  = 90
	auditPerPage   = 100
	maxListValues  = 50
)

// words splits a text field with several names.
func words(text string) ([]string, error) {
	fields := strings.FieldsFunc(text, func(character rune) bool {
		return character == ',' || character == ' ' || character == '\n' || character == '\r'
	})
	var result []string
	for _, field := range fields {
		if !slices.Contains(result, field) {
			result = append(result, field)
		}
	}
	if len(result) > maxListValues {
		return nil, refuse(http.StatusBadRequest, "The list can have at most %d names.", maxListValues)
	}
	return result, nil
}

// Schedules.

type scheduleRow struct {
	store.Schedule
	Problem string
	Runs    []store.ScheduleRun
}

type schedulesView struct {
	framed
	Rows    []scheduleRow
	Targets []string
	Zone    string
	Minimum string
}

func (visit *visit) handleSchedules() error {
	items, err := visit.database.Schedules(visit.ctx())
	if err != nil {
		return err
	}
	view := &schedulesView{Zone: visit.zone.String(), Minimum: plural(int(schedule.Minimum/time.Minute), "minute")}
	for _, item := range items {
		row := scheduleRow{Schedule: item, Runs: item.Runs}
		if !slices.ContainsFunc(visit.targets, func(target *clusterTarget) bool { return target.name == item.Target }) {
			row.Problem = "This cluster is not configured any more."
		}
		view.Rows = append(view.Rows, row)
	}
	for _, target := range visit.targets {
		view.Targets = append(view.Targets, target.name)
	}
	return visit.show(page{name: "schedules", title: "Schedules", description: "When KubeHunt scans by itself. Failed scans are repeated later each time, up to one hour apart."}, view)
}

func (visit *visit) handleCreateSchedule() error {
	target := visit.form("target")
	index := slices.IndexFunc(visit.targets, func(item *clusterTarget) bool { return item.name == target })
	if index < 0 {
		return refuse(http.StatusBadRequest, "Choose a cluster.")
	}
	zone := cmp.Or(visit.form("timezone"), visit.zone.String())
	expression, err := schedule.Parse(visit.form("expression"), zone)
	if err != nil {
		return refuse(http.StatusBadRequest, "%s", capitalize(err.Error()))
	}
	options := visit.targets[index].scanOptions
	item := store.Schedule{
		Target: target, Expression: visit.form("expression"), Timezone: zone, Namespaces: options.Namespaces,
		Images: visit.form("images") == "yes", Code: visit.form("code") == "yes" && options.CodePath != "", Enabled: true, NextRun: visit.scheduler.Plan(expression, visit.now),
	}
	var id int64
	if err := visit.changeNamed("schedule", func() string { return strconv.FormatInt(id, 10) }, store.Changes{"target": set(target), "expression": set(item.Expression), "timezone": set(zone), "images": set(item.Images)}, func(tx *store.Tx) (err error) {
		id, err = tx.CreateSchedule(item)
		return err
	}); err != nil {
		return err
	}
	return visit.redirect("/settings/scans", "saved")
}

func (visit *visit) schedule() (store.Schedule, error) {
	id, err := visit.pathID("id")
	if err != nil {
		return store.Schedule{}, err
	}
	items, err := visit.database.Schedules(visit.ctx())
	if err != nil {
		return store.Schedule{}, err
	}
	index := slices.IndexFunc(items, func(item store.Schedule) bool { return item.ID == id })
	if index < 0 {
		return store.Schedule{}, store.ErrNotFound
	}
	return items[index], nil
}

func (visit *visit) handleEnableSchedule() error {
	item, err := visit.schedule()
	if err != nil {
		return err
	}
	enabled := visit.form("enabled") == "yes"
	expression, err := schedule.Parse(item.Expression, item.Timezone)
	if err != nil {
		return err
	}
	if err := visit.change("schedule", visit.r.PathValue("id"), store.Changes{"enabled": changed(item.Enabled, enabled)}, func(tx *store.Tx) error {
		return tx.EnableSchedule(item.ID, enabled, visit.scheduler.Plan(expression, visit.now))
	}); err != nil {
		return err
	}
	if enabled {
		return visit.redirect("/settings/scans", "resumed")
	}
	return visit.redirect("/settings/scans", "paused")
}

func (visit *visit) handleDeleteSchedule() error {
	item, err := visit.schedule()
	if err != nil {
		return err
	}
	if item.Managed {
		return refuse(http.StatusConflict, "This schedule comes from the start options of KubeHunt. Pause it here, or remove it there.")
	}
	if err := visit.change("schedule", visit.r.PathValue("id"), store.Changes{"target": store.Change{Before: item.Target}}, func(tx *store.Tx) error { return tx.DeleteSchedule(item.ID) }); err != nil {
		return err
	}
	return visit.redirect("/settings/scans", "deleted")
}

// Users, groups, and teams.

type userRow struct {
	store.User
	Self  bool
	Local bool
	// Binding is the role that the form changes. Extra counts further ones.
	Binding store.Binding
	Extra   int
}

type usersView struct {
	framed
	Users    []userRow
	Groups   []store.Binding
	Teams    []store.Team
	Roles    []store.Role
	Provider bool
}

func (visit *visit) handleUsers() error {
	users, err := visit.database.Users(visit.ctx())
	if err != nil {
		return err
	}
	view := &usersView{Roles: store.Roles, Provider: visit.signIn != nil && visit.signIn.oidc != nil}
	for _, user := range users {
		row := userRow{User: user, Self: user.ID == visit.who.UserID, Local: user.Issuer == ""}
		if len(user.Bindings) > 0 {
			row.Binding, row.Extra = user.Bindings[0], len(user.Bindings)-1
		}
		view.Users = append(view.Users, row)
	}
	if view.Groups, err = visit.database.GroupBindings(visit.ctx()); err != nil {
		return err
	}
	if view.Teams, err = visit.database.Teams(visit.ctx()); err != nil {
		return err
	}
	return visit.show(page{name: "users", title: "Users and teams", description: "Who can sign in, and what they can see and change."}, view)
}

func (visit *visit) binding() (store.Binding, error) {
	role, err := auth.ParseRole(visit.form("role"))
	if err != nil {
		return store.Binding{}, refuse(http.StatusBadRequest, "Choose a role.")
	}
	namespaces, err := words(visit.form("namespaces"))
	if err != nil {
		return store.Binding{}, err
	}
	teams, err := words(visit.form("teams"))
	if err != nil {
		return store.Binding{}, err
	}
	if role == store.RoleAdmin && len(namespaces)+len(teams) > 0 {
		return store.Binding{}, refuse(http.StatusBadRequest, "An administrator always sees everything. Choose another role for a limited view.")
	}
	return store.Binding{Role: role, Namespaces: namespaces, Teams: teams}, nil
}

func bindingChanges(before, after store.Binding) store.Changes {
	return store.Changes{"role": changed(string(before.Role), string(after.Role)), "namespaces": changed(before.Namespaces, after.Namespaces), "teams": changed(before.Teams, after.Teams)}
}

func (visit *visit) handleCreateUser() error {
	name, password := visit.form("username"), visit.r.PostForm.Get("password")
	if err := checkUsername(name); err != nil {
		return refuse(http.StatusBadRequest, "%s.", capitalize(err.Error()))
	}
	if err := auth.CheckPassword(password); err != nil {
		return refuse(http.StatusBadRequest, "%s.", capitalize(err.Error()))
	}
	binding, err := visit.binding()
	if err != nil {
		return err
	}
	if _, err := visit.database.UserByName(visit.ctx(), name); err == nil {
		return refuse(http.StatusConflict, "There is already a user with this name.")
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return err
	}
	var id int64
	changes := bindingChanges(store.Binding{}, binding)
	changes["username"] = set(name)
	if err := visit.changeNamed("user", func() string { return strconv.FormatInt(id, 10) }, changes, func(tx *store.Tx) (err error) {
		id, err = tx.CreateUser(store.User{Username: name, PasswordHash: hash, Bindings: []store.Binding{binding}})
		return err
	}); err != nil {
		return err
	}
	return visit.redirect("/settings/users", "saved")
}

func (visit *visit) user() (store.User, error) {
	id, err := visit.pathID("id")
	if err != nil {
		return store.User{}, err
	}
	return visit.database.User(visit.ctx(), id)
}

func (visit *visit) handleUpdateUser() error {
	user, err := visit.user()
	if err != nil {
		return err
	}
	binding, err := visit.binding()
	if err != nil {
		return err
	}
	version, _ := strconv.Atoi(visit.form("version"))
	disabled := visit.form("disabled") == "yes"
	if user.ID == visit.who.UserID && disabled {
		return refuse(http.StatusBadRequest, "You cannot turn off your own account.")
	}
	before, bindings := store.Binding{}, []store.Binding{binding}
	if len(user.Bindings) > 0 {
		before, bindings = user.Bindings[0], append(bindings, user.Bindings[1:]...)
	}
	changes := bindingChanges(before, binding)
	changes["disabled"] = changed(user.Disabled, disabled)
	if err := visit.change("user", visit.r.PathValue("id"), changes, func(tx *store.Tx) error {
		return tx.UpdateUser(user.ID, version, disabled, bindings)
	}); err != nil {
		return err
	}
	return visit.redirect("/settings/users", "saved")
}

func (visit *visit) handleDeleteUser() error {
	user, err := visit.user()
	if err != nil {
		return err
	}
	if user.ID == visit.who.UserID {
		return refuse(http.StatusBadRequest, "You cannot delete your own account.")
	}
	if visit.form("confirm") != user.Username {
		return refuse(http.StatusBadRequest, "Type the name of the user to delete the account with its own dashboards and keys.")
	}
	if err := visit.change("user", visit.r.PathValue("id"), store.Changes{"username": store.Change{Before: user.Username}}, func(tx *store.Tx) error { return tx.DeleteUser(user.ID) }); err != nil {
		return err
	}
	return visit.redirect("/settings/users", "deleted")
}

func (visit *visit) handleSignOutUser() error {
	user, err := visit.user()
	if err != nil {
		return err
	}
	if err := visit.change("user", visit.r.PathValue("id"), nil, func(tx *store.Tx) error { return tx.EndSessions(user.ID) }); err != nil {
		return err
	}
	return visit.redirect("/settings/users", "sessions")
}

func (visit *visit) handleResetPassword() error {
	user, err := visit.user()
	if err != nil {
		return err
	}
	if user.Issuer != "" {
		return refuse(http.StatusConflict, "This person signs in through the identity provider.")
	}
	if err := visit.setPassword(user, visit.r.PostForm.Get("password")); err != nil {
		return err
	}
	return visit.redirect("/settings/users", "password")
}

func (visit *visit) setPassword(user store.User, password string) error {
	if err := auth.CheckPassword(password); err != nil {
		return refuse(http.StatusBadRequest, "%s.", capitalize(err.Error()))
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return err
	}
	return visit.change("user", strconv.FormatInt(user.ID, 10), nil, func(tx *store.Tx) error { return tx.SetPassword(user.ID, hash) })
}

func (visit *visit) handleAddGroup() error {
	name := visit.form("group")
	if name == "" || len(name) > 200 {
		return refuse(http.StatusBadRequest, "Enter the name of a group from the identity provider.")
	}
	binding, err := visit.binding()
	if err != nil {
		return err
	}
	binding.Group = name
	changes := bindingChanges(store.Binding{}, binding)
	changes["name"] = set(name)
	if err := visit.change("group", name, changes, func(tx *store.Tx) error {
		_, err := tx.AddGroupBinding(binding)
		return err
	}); err != nil {
		return err
	}
	return visit.redirect("/settings/users#groups", "")
}

func (visit *visit) handleDeleteGroup() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	if err := visit.change("group", visit.r.PathValue("id"), nil, func(tx *store.Tx) error { return tx.DeleteGroupBinding(id) }); err != nil {
		return err
	}
	return visit.redirect("/settings/users#groups", "")
}

func (visit *visit) handleSaveTeam() error {
	name := visit.form("name")
	if name == "" || len(name) > 100 {
		return refuse(http.StatusBadRequest, "Enter a team name with up to 100 characters.")
	}
	members, err := words(visit.form("members"))
	if err != nil {
		return err
	}
	for _, member := range members {
		if _, err := visit.database.UserByName(visit.ctx(), member); err != nil {
			return refuse(http.StatusBadRequest, "There is no user named %q.", member)
		}
	}
	if err := visit.change("team", name, store.Changes{"name": set(name), "count": set(len(members))}, func(tx *store.Tx) error {
		_, err := tx.SaveTeam(name, members)
		return err
	}); err != nil {
		return err
	}
	return visit.redirect("/settings/users#teams", "")
}

func (visit *visit) handleDeleteTeam() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	if err := visit.change("team", visit.r.PathValue("id"), nil, func(tx *store.Tx) error {
		_, err := tx.DeleteTeam(id)
		return err
	}); err != nil {
		return err
	}
	return visit.redirect("/settings/users#teams", "")
}

type passwordView struct {
	framed
	Local bool
}

func (visit *visit) handlePasswordPage() error {
	view := &passwordView{}
	if visit.who.UserID != 0 {
		user, err := visit.database.User(visit.ctx(), visit.who.UserID)
		if err != nil {
			return err
		}
		view.Local = user.PasswordHash != ""
	}
	return visit.show(page{name: "password", title: "Change password", description: "You stay signed in here, and every other session ends."}, view)
}

func (visit *visit) handleChangePassword() error {
	if visit.who.UserID == 0 {
		return store.ErrNotFound
	}
	user, err := visit.database.User(visit.ctx(), visit.who.UserID)
	if err != nil {
		return err
	}
	if user.PasswordHash == "" {
		return refuse(http.StatusConflict, "You sign in through the identity provider. Change the password there.")
	}
	key := "account:" + strings.ToLower(user.Username)
	if wait := visit.signIn.throttle.Wait(key); wait > 0 {
		return refuse(http.StatusTooManyRequests, "Too many failed tries. Try again in %s.", plural(int(wait/time.Second)+1, "second"))
	}
	matches, _, err := auth.VerifyPassword(visit.r.PostForm.Get("current"), user.PasswordHash)
	if err != nil {
		return err
	}
	if !matches {
		visit.signIn.throttle.Fail(key)
		return refuse(http.StatusForbidden, "The current password is wrong.")
	}
	if visit.r.PostForm.Get("password") != visit.r.PostForm.Get("repeat") {
		return refuse(http.StatusBadRequest, "The two new passwords are different.")
	}
	if err := visit.setPassword(user, visit.r.PostForm.Get("password")); err != nil {
		return err
	}
	// The change ended every session, so this browser gets a new one.
	return visit.open(user, "/account/password?done=password")
}

// API keys.

type keyRow struct {
	store.APIKey
	Mine, Expired, Unused bool
}

type keysView struct {
	framed
	Keys   []keyRow
	Scopes []auth.Permission
	// Secret is the new key. It is shown once.
	Secret string
	Name   string
	Days   int
	Limit  int
}

func (visit *visit) keysView() (*keysView, error) {
	owner := visit.who.UserID
	if visit.who.Can(auth.Administer) {
		owner = -1
	}
	keys, err := visit.database.APIKeys(visit.ctx(), owner)
	view := &keysView{Days: defaultKeyDays, Limit: maximumKeyDays}
	for _, key := range keys {
		row := keyRow{APIKey: key, Mine: key.UserID == visit.who.UserID, Expired: !visit.now.Before(key.ExpiresAt)}
		used := key.LastUsed
		if used.IsZero() {
			used = key.CreatedAt
		}
		row.Unused = key.RevokedAt.IsZero() && !row.Expired && visit.now.Sub(used) > unusedKeyDays*24*time.Hour
		view.Keys = append(view.Keys, row)
	}
	for _, permission := range auth.Grantable {
		if visit.who.Can(permission) {
			view.Scopes = append(view.Scopes, permission)
		}
	}
	return view, err
}

var keysPage = page{name: "keys", title: "API keys", description: "Credentials for scripts. A key never does more than its scopes and its owner allow."}

func (visit *visit) handleKeys() error {
	view, err := visit.keysView()
	if err != nil {
		return err
	}
	return visit.show(keysPage, view)
}

func (visit *visit) handleCreateKey() error {
	name := visit.form("name")
	if name == "" || len(name) > 80 {
		return refuse(http.StatusBadRequest, "Give the key a name with up to 80 characters.")
	}
	days, err := strconv.Atoi(visit.form("days"))
	if err != nil || days < 1 || days > maximumKeyDays {
		return refuse(http.StatusBadRequest, "A key can be valid for 1 to %d days.", maximumKeyDays)
	}
	scopes := visit.r.PostForm["scope"]
	if len(scopes) == 0 {
		return refuse(http.StatusBadRequest, "Choose at least one scope.")
	}
	for _, scope := range scopes {
		if !slices.Contains(auth.Grantable, auth.Permission(scope)) || !visit.who.Can(auth.Permission(scope)) {
			return refuse(http.StatusForbidden, "You cannot give a key the scope %q, because your role does not have it.", scope)
		}
	}
	token, _, err := auth.NewToken()
	if err != nil {
		return err
	}
	secret := keyPrefix + token
	key := store.APIKey{Hash: auth.HashToken(secret), Prefix: secret[:len(keyPrefix)+8], Name: name, UserID: visit.who.UserID, Scopes: scopes, ExpiresAt: visit.now.AddDate(0, 0, days)}
	var id int64
	if err := visit.changeNamed("api_key", func() string { return strconv.FormatInt(id, 10) }, store.Changes{"name": set(name), "scopes": set(scopes), "expires_at": set(key.ExpiresAt.UTC().Format(time.RFC3339))}, func(tx *store.Tx) (err error) {
		id, err = tx.CreateAPIKey(key)
		return err
	}); err != nil {
		return err
	}
	view, err := visit.keysView()
	if err != nil {
		return err
	}
	view.Secret, view.Name = secret, name
	return visit.show(keysPage, view)
}

func (visit *visit) handleRevokeKey() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	owner := visit.who.UserID
	if visit.who.Can(auth.Administer) {
		owner = -1
	}
	if err := visit.change("api_key", visit.r.PathValue("id"), nil, func(tx *store.Tx) error { return tx.RevokeAPIKey(id, owner) }); err != nil {
		return err
	}
	return visit.redirect("/settings/keys", "revoked")
}

// Audit records.

type auditChange struct{ Field, Before, After string }

type auditRow struct {
	store.Event
	Changes []auditChange
}

type auditView struct {
	framed
	Ranges  []sortLink
	Facets  []facet
	Filters []facetValue
	Search  string
	Hidden  []hiddenField
	Chart   template.HTML
	Rows    []auditRow
	Next    string
	Newest  string
	Denied  string
	Clear   string
	CSV     string
	Check   string
	Report  *store.ChainReport
	Keep    int
}

func (visit *visit) auditFilter() (pageQuery, store.AuditFilter, analytics.Span) {
	address := parseQuery("/settings/audit", visit.r.URL.Query(), "range", "actor", "action", "entity_type", "outcome", "id", "q", "before")
	span := analytics.NewSpan(address.Get("range"), visit.now)
	filter := store.AuditFilter{
		Actors: address.values["actor"], Actions: address.values["action"], Entities: address.values["entity_type"], Outcomes: address.values["outcome"],
		EntityID: address.Get("id"), Search: address.Get("q"), From: span.From,
	}
	filter.Before, _ = strconv.ParseInt(address.Get("before"), 10, 64)
	return address, filter, span
}

func showValue(value any) string {
	switch value := value.(type) {
	case nil:
		return ""
	case string:
		return value
	}
	data, err := json.Marshal(value)
	if err != nil {
		return fmt.Sprint(value)
	}
	return string(data)
}

func auditRows(events []store.Event) []auditRow {
	rows := make([]auditRow, len(events))
	for index, event := range events {
		rows[index].Event = event
		names := make([]string, 0, len(event.Changes))
		for name := range event.Changes {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			change := event.Changes[name]
			before, after := showValue(change.Before), showValue(change.After)
			if before != after {
				rows[index].Changes = append(rows[index].Changes, auditChange{strings.ReplaceAll(name, "_", " "), before, after})
			}
		}
	}
	return rows
}

func (visit *visit) handleAudit() error {
	address, filter, span := visit.auditFilter()
	view := &auditView{Search: filter.Search, Clear: "/settings/audit", Denied: "/settings/audit?outcome=denied", Check: address.With("check", "1")}
	for _, preset := range analytics.Presets {
		next := address.clone()
		next.values.Del("before")
		view.Ranges = append(view.Ranges, sortLink{Label: preset.Label, URL: next.With("range", preset.Name), Active: preset.Name == span.Name})
	}
	facets, err := visit.database.AuditFacets(visit.ctx(), filter)
	if err != nil {
		return err
	}
	for _, item := range []struct{ key, name string }{{"outcome", "Outcome"}, {"actor", "Person"}, {"action", "Action"}, {"entity_type", "Record"}} {
		group := facet{Name: item.name}
		for _, count := range facets[item.key] {
			next := address.clone()
			next.values.Del("before")
			entry := facetValue{Label: count.Value, URL: next.toggle(item.key, count.Value), Count: count.Count, Active: address.has(item.key, count.Value)}
			if entry.Active {
				view.Filters = append(view.Filters, facetValue{Label: item.name + ": " + entry.Label, URL: entry.URL})
			}
			if len(group.Values) >= facetValues && !entry.Active {
				group.Hidden++
				continue
			}
			group.Values = append(group.Values, entry)
		}
		if len(group.Values) > 0 {
			view.Facets = append(view.Facets, group)
		}
	}
	for key, values := range address.values {
		if key != "q" && key != "before" {
			for _, value := range values {
				view.Hidden = append(view.Hidden, hiddenField{key, value})
			}
		}
	}
	unpaged := filter
	unpaged.Before = 0
	times, err := visit.database.AuditTimes(visit.ctx(), unpaged)
	if err != nil {
		return err
	}
	if len(times) > 0 {
		view.Chart = chart.Timeline(chart.Time{Width: visit.listWidth(), Height: 120, Summary: "Audit records over time", Display: "bars", Starts: starts(span), Hourly: span.Step == "hour", Whole: true, Partial: true, Lines: []chart.Line{{Name: "Records", Color: "color-1", Points: bucketed(times, span)}}})
	}
	filter.Limit = auditPerPage + 1
	events, err := visit.database.AuditEvents(visit.ctx(), filter)
	if err != nil {
		return err
	}
	if filter.Before > 0 {
		view.Newest = address.With("before", "")
	}
	if len(events) > auditPerPage {
		events = events[:auditPerPage]
		view.Next = address.With("before", strconv.FormatInt(events[len(events)-1].Seq, 10))
	}
	view.Rows = auditRows(events)
	export := address.clone()
	export.values.Del("before")
	export.path = "/settings/audit.csv"
	view.CSV = export.String()
	retention, err := visit.database.Retention(visit.ctx())
	if err != nil {
		return err
	}
	view.Keep = retention.Audit
	if visit.r.URL.Query().Get("check") == "1" {
		report, err := visit.database.VerifyAudit(visit.ctx())
		if err != nil {
			return err
		}
		view.Report = &report
	}
	return visit.show(page{name: "audit", title: "Audit records", description: "Every sign-in, change, export, and refused request. Records cannot be changed or deleted here."}, view)
}

func (visit *visit) handleAuditCSV() error {
	_, filter, _ := visit.auditFilter()
	filter.Before, filter.Limit = 0, exportLimit
	events, err := visit.database.AuditEvents(visit.ctx(), filter)
	if err != nil {
		return err
	}
	var output bytes.Buffer
	writer := csv.NewWriter(&output)
	_ = writer.Write([]string{"seq", "time", "actor_type", "actor", "action", "entity_type", "entity_id", "outcome", "address", "request_id", "changes"})
	for _, event := range events {
		changes, err := json.Marshal(event.Changes)
		if err != nil {
			return err
		}
		row := []string{strconv.FormatInt(event.Seq, 10), event.At.UTC().Format(time.RFC3339Nano), event.Actor.Type, event.Actor.Name, event.Action, event.EntityType, event.EntityID, event.Outcome, event.Actor.Address, event.Actor.RequestID, string(changes)}
		for index := range row {
			row[index] = dashboard.Plain(row[index])
		}
		if err := writer.Write(row); err != nil {
			return err
		}
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return err
	}
	if err := visit.database.Audit(visit.ctx(), store.Event{Actor: visit.who.Actor, Action: "audit.export", EntityType: "audit", EntityID: "list", Outcome: store.OutcomeSuccess, Changes: store.Changes{"format": set("csv"), "count": set(len(events))}}); err != nil {
		return err
	}
	return visit.download("kubehunt-audit.csv", "text/csv; charset=utf-8", output.Bytes())
}

// Retention.

type retentionView struct {
	framed
	store.Retention
	Path string
}

func (visit *visit) handleRetention() error {
	retention, err := visit.database.Retention(visit.ctx())
	if err != nil {
		return err
	}
	return visit.show(page{name: "retention", title: "Retention", description: "How long KubeHunt keeps its records. Open findings and the latest scan of each cluster always stay."}, &retentionView{Retention: retention, Path: visit.database.Path()})
}

func (visit *visit) handleSaveRetention() error {
	before, err := visit.database.Retention(visit.ctx())
	if err != nil {
		return err
	}
	after := before
	for name, target := range map[string]*int{"snapshots": &after.Snapshots, "measurements": &after.Measurements, "audit": &after.Audit} {
		if *target, err = strconv.Atoi(visit.form(name)); err != nil {
			return refuse(http.StatusBadRequest, "Enter a number of days.")
		}
	}
	if err := after.Validate(); err != nil {
		return refuse(http.StatusBadRequest, "%s.", capitalize(err.Error()))
	}
	changes := store.Changes{"retention_snapshot_days": changed(before.Snapshots, after.Snapshots), "retention_measurement_days": changed(before.Measurements, after.Measurements), "retention_audit_days": changed(before.Audit, after.Audit)}
	if err := visit.change("setting", "retention", changes, func(tx *store.Tx) error { return tx.SetRetention(after) }); err != nil {
		return err
	}
	return visit.redirect("/settings/retention", "saved")
}
