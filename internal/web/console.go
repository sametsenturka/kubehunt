package web

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sametsenturka/kubehunt/internal/ai"
	"github.com/sametsenturka/kubehunt/internal/app"
	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/cloud"
	"github.com/sametsenturka/kubehunt/internal/compliance"
	"github.com/sametsenturka/kubehunt/internal/connect"
	"github.com/sametsenturka/kubehunt/internal/custom"
	"github.com/sametsenturka/kubehunt/internal/detect"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/monitor"
	"github.com/sametsenturka/kubehunt/internal/notify"
	"github.com/sametsenturka/kubehunt/internal/ownership"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/rules"
	"github.com/sametsenturka/kubehunt/internal/schedule"
	"github.com/sametsenturka/kubehunt/internal/store"
	"github.com/sametsenturka/kubehunt/internal/work"
)

const (
	maxFormBodyBytes = 64 << 10
	maxJSONBodyBytes = 512 << 10
	requestTimeout   = 25 * time.Second
	apiPrefix        = "/api/v1/"
)

// console serves every cluster, page, and API route of one KubeHunt process.
type console struct {
	root        context.Context
	database    *store.Store
	analyzer    ai.Analyzer
	template    *template.Template
	static      fs.FS
	scheduler   *schedule.Scheduler
	watcher     *monitor.Watcher
	queue       *notify.Queue
	connections *connect.Service
	detect      *detect.Service
	// printer is nil without a browser for PDF files.
	printer *printer
	shelf   shelf
	// reportNow starts the reports that are due without waiting.
	reportNow chan struct{}
	targets   []*clusterTarget
	routes    []route
	handler   http.Handler
	origins   *http.CrossOriginProtection
	limits    *limiter

	// signIn is nil when the console runs without accounts. Then local is the
	// only person, and localOnly refuses requests that name another host.
	signIn    *signIn
	local     *auth.Principal
	localOnly bool

	// tables keeps the ownership table that is in use.
	tables ownership.Tables

	zone *time.Location
	// builtin holds the frameworks that are part of the program, knownRules the
	// severity of every rule, and ruleTitles its name.
	builtin    []compliance.Framework
	knownRules map[string]domain.Severity
	ruleTitles map[string]string
	// ruleFacts describes every rule.
	ruleFacts map[string]rules.Metadata
	// repeats runs requests with an idempotency key one after the other.
	repeats sync.Mutex
	// trying has room for the people who try a rule at the moment.
	trying chan struct{}
	// scans waits for running scans at shutdown.
	scans sync.WaitGroup
	// assisting holds the investigations that run at the moment.
	assisting investigators

	// Multi-cloud scanning runtime.
	scanner            app.ClusterScanner
	cloudControlPlanes map[string]app.CloudControlPlane
	cloudSealer        *cloud.Sealer
	cloudSecretsDir    string
	cloudScanMu        sync.Mutex
	cloudScans         map[int64]bool
}

// route is one address of the console. A route without a permission is refused,
// and a test checks that every route has one.
type route struct {
	method, pattern string
	permission      auth.Permission
	// action is the audit action that a write creates.
	action string
	handle func(*visit) error
}

// problem is an error with a message for the person who sent the request.
type problem struct {
	status  int
	message string
	// fields adds details to an API answer.
	fields map[string]any
}

func (problem *problem) Error() string { return problem.message }

func refuse(status int, format string, values ...any) error {
	return &problem{status: status, message: fmt.Sprintf(format, values...)}
}

// visit is one request with its person, cluster, and time.
type visit struct {
	*console
	w       http.ResponseWriter
	r       *http.Request
	who     *auth.Principal
	id      string
	now     time.Time
	action  string
	cluster selection
	// titles holds the titles of rules once they are needed.
	titles map[string]string
	// organization holds the rules of the organization once they are needed.
	organization []organizationRule
}

func (visit *visit) ctx() context.Context { return visit.r.Context() }

func (visit *visit) api() bool { return strings.HasPrefix(visit.r.URL.Path, apiPrefix) }

// programs reports whether the address is for programs and not for people.
func (visit *visit) programs() bool {
	return visit.api() || visit.r.URL.Path == "/metrics" || visit.r.URL.Path == mcpPath
}

// access is what the person may read.
func (visit *visit) access() store.Access { return visit.who.Access(auth.View) }

func newConsole(ctx context.Context, database *store.Store, analyzer ai.Analyzer) (*console, error) {
	if ctx == nil {
		return nil, errors.New("context is nil")
	}
	if analyzer == nil {
		return nil, errors.New("AI analyzer is nil")
	}
	console := &console{root: ctx, database: database, analyzer: analyzer, local: auth.Local(), origins: http.NewCrossOriginProtection(), limits: newLimiter(), zone: time.UTC, reportNow: make(chan struct{}, 1), trying: make(chan struct{}, triesAtOnce), cloudScans: make(map[int64]bool)}
	var err error
	if console.local.CSRF, _, err = auth.NewToken(); err != nil {
		return nil, fmt.Errorf("create CSRF token: %w", err)
	}
	if err = console.loadFrameworks(); err != nil {
		return nil, fmt.Errorf("load compliance frameworks: %w", err)
	}
	if console.template, err = console.parseTemplates(); err != nil {
		return nil, fmt.Errorf("parse dashboard template: %w", err)
	}
	if console.static, err = fs.Sub(embeddedFiles, "static"); err != nil {
		return nil, fmt.Errorf("load embedded static files: %w", err)
	}
	console.scheduler = schedule.New(database, console.runSchedule)
	console.queue = notify.NewQueue(database, &notify.Sender{Secrets: notify.Secrets{Directory: notify.DefaultSecrets}, Now: database.Now, Open: console.openReport})
	console.connections = connect.New(database, console.queue.Sender)
	console.watcher = monitor.NewWatcher(database)
	console.detect = detect.New(database)
	console.detect.Cluster = console.clusterID
	console.detect.Found = func() {
		console.watcher.Scanned()
		console.connections.Wake()
	}
	console.watcher.Queued = console.queue.Wake
	console.watcher.Targets = func() []string {
		names := make([]string, len(console.targets))
		for index, target := range console.targets {
			names[index] = target.name
		}
		return names
	}
	console.routes = console.routeTable()
	mux := http.NewServeMux()
	files := http.StripPrefix("/static/", http.FileServerFS(console.static))
	mux.HandleFunc("GET /static/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		if strings.HasSuffix(r.URL.Path, ".woff2") {
			// Embedded files have no validator. Without a lifetime, every page would load the font again and flicker.
			w.Header().Set("Cache-Control", "max-age=604800")
			w.Header().Set("Content-Type", "font/woff2")
		}
		files.ServeHTTP(w, r)
	})
	for _, item := range console.routes {
		mux.HandleFunc(item.method+" "+item.pattern, console.serve(item))
	}
	console.handler = console.guard(mux)
	return console, nil
}

func (console *console) addTarget(name string, scanner app.ClusterScanner, options app.ScanOptions) (*clusterTarget, error) {
	if scanner == nil {
		return nil, errors.New("scanner is nil")
	}
	if slices.ContainsFunc(console.targets, func(other *clusterTarget) bool { return other.name == name }) {
		return nil, fmt.Errorf("two clusters are named %q", name)
	}
	target := &clusterTarget{console: console, name: name, scanner: scanner, scanOptions: options, csrfToken: console.local.CSRF}
	console.targets = append(console.targets, target)
	return target, nil
}

// clusterID returns the ID of a configured cluster, or nothing before its first
// scan.
func (console *console) clusterID(name string) string {
	index := slices.IndexFunc(console.targets, func(target *clusterTarget) bool { return target.name == name })
	if index < 0 {
		return ""
	}
	return console.targets[index].snapshot().ClusterID
}

func (console *console) now() time.Time { return console.database.Now().In(console.zone) }

// guard adds the security headers and an ID to every request, and refuses
// requests that a page of another site sent.
func (console *console) guard(mux *http.ServeMux) http.Handler {
	return securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _, err := auth.NewToken()
		if err != nil {
			http.Error(w, "no random numbers", http.StatusInternalServerError)
			return
		}
		id = id[:16]
		w.Header().Set("X-Request-Id", id)
		visit := &visit{console: console, w: w, r: r, id: id, now: console.now()}
		if console.localOnly && !loopbackHost(r.Host) {
			// Another site can point its own name at this computer.
			visit.fail(refuse(http.StatusMisdirectedRequest, "Open the console with its loopback address, such as http://127.0.0.1:8080."))
			return
		}
		handler, pattern := mux.Handler(r)
		if pattern == "" {
			answer := &probe{header: w.Header()}
			handler.ServeHTTP(answer, r)
			switch {
			case answer.status == http.StatusMethodNotAllowed:
				visit.fail(refuse(answer.status, "This address does not allow %s requests.", r.Method))
			case answer.status >= 300 && answer.status < 400:
				w.WriteHeader(answer.status)
			default:
				visit.fail(refuse(http.StatusNotFound, "There is no page at this address."))
			}
			return
		}
		ctx, cancel := context.WithTimeout(context.WithValue(r.Context(), requestKey{}, id), requestTimeout)
		defer cancel()
		mux.ServeHTTP(w, r.WithContext(ctx))
	}))
}

type requestKey struct{}

// probe learns the status that the router would send.
type probe struct {
	header http.Header
	status int
}

func (probe *probe) Header() http.Header            { return probe.header }
func (probe *probe) Write(data []byte) (int, error) { return len(data), nil }
func (probe *probe) WriteHeader(status int)         { probe.status = status }

func loopbackHost(host string) bool {
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	address := net.ParseIP(strings.Trim(host, "[]"))
	return address != nil && address.IsLoopback()
}

// serve is the only way to a handler. It decides who asks, and refuses by
// default.
func (console *console) serve(route route) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, _ := r.Context().Value(requestKey{}).(string)
		visit := &visit{console: console, w: w, r: r, id: id, now: console.now(), action: route.action}
		if err := visit.enter(route); err != nil {
			visit.fail(err)
			return
		}
		if err := route.handle(visit); err != nil {
			visit.fail(err)
		}
	}
}

func (visit *visit) enter(route route) error {
	if err := visit.identify(); err != nil {
		return err
	}
	actor := store.Actor{Type: "anonymous", Name: "anonymous"}
	if visit.who != nil {
		actor = visit.who.Actor
	}
	actor.Address, actor.RequestID = clientAddress(visit.r), visit.id
	if visit.who != nil {
		person := *visit.who
		person.Actor = actor
		visit.who = &person
	}
	if route.permission != auth.Public {
		if visit.who == nil {
			return refuse(http.StatusUnauthorized, "Sign in to continue.")
		}
		if route.permission == "" || !visit.who.Can(route.permission) {
			if err := visit.database.Audit(visit.ctx(), store.Event{Actor: actor, Action: "access.denied", EntityType: "route", EntityID: visit.r.Method + " " + visit.r.URL.Path, Outcome: store.OutcomeDenied}); err != nil {
				return err
			}
			return refuse(http.StatusForbidden, "Your role does not allow this. It needs the %q permission. Ask an administrator of KubeHunt.", route.permission)
		}
	}
	if err := visit.checkOrigin(); err != nil {
		return err
	}
	return visit.selectCluster()
}

// checkOrigin protects writes from a browser. An API key is not sent by a
// browser on its own, so it needs no token.
func (visit *visit) checkOrigin() error {
	if visit.r.Method == http.MethodGet || visit.r.Method == http.MethodHead {
		return nil
	}
	if visit.who != nil && visit.who.KeyScopes != nil {
		visit.r.Body = http.MaxBytesReader(visit.w, visit.r.Body, visit.bodyLimit(maxJSONBodyBytes))
		return nil
	}
	if err := visit.origins.Check(visit.r); err != nil {
		return refuse(http.StatusForbidden, "The request came from another site.")
	}
	token := visit.r.Header.Get("X-CSRF-Token")
	if strings.HasPrefix(visit.r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		visit.r.Body = http.MaxBytesReader(visit.w, visit.r.Body, visit.bodyLimit(maxFormBodyBytes))
		if err := visit.r.ParseForm(); err != nil {
			return refuse(http.StatusBadRequest, "invalid form")
		}
		token = visit.r.PostForm.Get("csrf_token")
	} else if strings.HasPrefix(visit.r.Header.Get("Content-Type"), "multipart/form-data") {
		visit.r.Body = http.MaxBytesReader(visit.w, visit.r.Body, visit.bodyLimit(maxFormBodyBytes))
		if err := visit.r.ParseMultipartForm(memoryUpload); err != nil {
			return refuse(http.StatusBadRequest, "The form is not valid, or its file is too large.")
		}
		token = visit.r.PostForm.Get("csrf_token")
	} else {
		visit.r.Body = http.MaxBytesReader(visit.w, visit.r.Body, visit.bodyLimit(maxJSONBodyBytes))
	}
	expected := ""
	if visit.who != nil && visit.r.URL.Path != "/login" {
		expected = visit.who.CSRF
	} else if cookie, err := visit.r.Cookie(loginCookie); err == nil {
		expected = cookie.Value
	}
	if expected == "" || subtle.ConstantTimeCompare([]byte(token), []byte(expected)) != 1 {
		return refuse(http.StatusForbidden, "invalid request token")
	}
	return nil
}

// bodyLimit makes room for frameworks and rules, whose text grows inside a form,
// and for an ownership table.
func (visit *visit) bodyLimit(usual int64) int64 {
	if visit.r.URL.Path == "/settings/frameworks" || strings.HasPrefix(visit.r.URL.Path, "/settings/frameworks/") || strings.HasPrefix(visit.r.URL.Path, apiPrefix+"frameworks") {
		return 3*compliance.MaxBytes + usual
	}
	if strings.HasPrefix(visit.r.URL.Path, ingestPrefix) {
		return detect.LargestBody
	}
	if visit.r.URL.Path == ownersPath || strings.HasPrefix(visit.r.URL.Path, apiPrefix+"ownership/table") {
		return ownership.LargestTable + usual
	}
	if visit.r.URL.Path == rulesPath+"/import" || visit.r.URL.Path == apiPrefix+"rules/import" {
		return largestImport + usual
	}
	if strings.HasPrefix(visit.r.URL.Path, rulesPath+"/") || strings.HasPrefix(visit.r.URL.Path, apiPrefix+"rules") {
		return 3*custom.MaxBytes + usual
	}
	return usual
}

func clientAddress(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// explain turns an error into a status and a message without internal details.
func explain(err error) (int, string, map[string]any) {
	var known *problem
	var wrong *query.Error
	var large *http.MaxBytesError
	var refused *work.Problem
	switch {
	case errors.As(err, &known):
		return known.status, known.message, known.fields
	case errors.As(err, &refused):
		return refused.Status, refused.Message, nil
	case errors.As(err, &wrong):
		fields := map[string]any{"start": wrong.Start, "end": wrong.End}
		if wrong.Suggestion != "" {
			fields["suggestion"] = wrong.Suggestion
		}
		return http.StatusBadRequest, wrong.Message, fields
	case errors.As(err, &large):
		return http.StatusRequestEntityTooLarge, "The request is too large.", nil
	case errors.Is(err, store.ErrNotFound):
		return http.StatusNotFound, "This record does not exist, or you cannot see it.", nil
	case errors.Is(err, store.ErrConflict):
		return http.StatusConflict, "Someone else changed this record after you opened it. Reload it, and then make your change again.", nil
	case errors.Is(err, store.ErrLastAdmin):
		return http.StatusConflict, capitalize(store.ErrLastAdmin.Error()) + ".", nil
	case errors.Is(err, store.ErrCursor):
		return http.StatusBadRequest, "The cursor does not belong to this list. Start again without a cursor.", nil
	case errors.Is(err, context.DeadlineExceeded):
		return http.StatusServiceUnavailable, "The request took too long. Choose a shorter time range or a narrower filter.", nil
	}
	return http.StatusInternalServerError, "Something went wrong in KubeHunt. The log has the details under this request ID.", nil
}

func (visit *visit) fail(err error) {
	status, message, fields := explain(err)
	if status == http.StatusInternalServerError && !errors.Is(err, context.Canceled) {
		slog.Error("request failed", "request_id", visit.id, "method", visit.r.Method, "path", visit.r.URL.Path, "error", err)
	}
	if visit.programs() {
		visit.apiProblem(status, message, fields)
		return
	}
	if status == http.StatusUnauthorized && visit.r.Method == http.MethodGet && visit.wantsPage() {
		http.Redirect(visit.w, visit.r, "/login?"+url.Values{"next": {visit.r.URL.RequestURI()}}.Encode(), http.StatusSeeOther)
		return
	}
	if !visit.wantsPage() {
		http.Error(visit.w, message, status)
		return
	}
	data := visit.shell(page{name: "error", title: http.StatusText(status)})
	data.Content = struct {
		Message, RequestID string
		Retry              bool
	}{message, visit.id, status >= 500 && visit.r.Method == http.MethodGet}
	visit.write(status, "error-page", data)
}

// wantsPage is false for requests from the page scripts, which show the plain
// message in place.
func (visit *visit) wantsPage() bool {
	return !strings.HasPrefix(visit.r.Header.Get("Content-Type"), "application/json") && visit.r.Header.Get("X-Requested-With") == "" && !strings.HasPrefix(visit.r.Header.Get("Sec-Fetch-Dest"), "empty")
}

func (visit *visit) apiProblem(status int, message string, fields map[string]any) {
	document := map[string]any{"type": "about:blank", "title": http.StatusText(status), "status": status, "detail": message, "request_id": visit.id}
	for name, value := range fields {
		document[name] = value
	}
	if status == http.StatusUnauthorized {
		visit.w.Header().Set("WWW-Authenticate", `Bearer realm="kubehunt"`)
	}
	visit.w.Header().Set("Content-Type", "application/problem+json")
	visit.w.WriteHeader(status)
	_ = json.NewEncoder(visit.w).Encode(document)
}

// write renders a template completely before the first byte is sent, so an
// error never leaves half a page.
func (visit *visit) write(status int, name string, data any) {
	var output bytes.Buffer
	if err := visit.template.ExecuteTemplate(&output, name, data); err != nil {
		slog.Error("cannot render a page", "request_id", visit.id, "template", name, "error", err)
		http.Error(visit.w, "render dashboard", http.StatusInternalServerError)
		return
	}
	visit.w.Header().Set("Content-Type", "text/html; charset=utf-8")
	visit.w.WriteHeader(status)
	_, _ = visit.w.Write(output.Bytes())
}

func (visit *visit) json(status int, value any) error {
	var output bytes.Buffer
	encoder := json.NewEncoder(&output)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return err
	}
	visit.w.Header().Set("Content-Type", "application/json")
	visit.w.WriteHeader(status)
	_, err := visit.w.Write(output.Bytes())
	if err != nil {
		return nil // The reader is gone.
	}
	return nil
}

func (visit *visit) download(name, contentType string, data []byte) error {
	visit.w.Header().Set("Content-Type", contentType)
	visit.w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	_, _ = visit.w.Write(data)
	return nil
}

// change runs a write together with its audit record. If one fails, neither is
// stored.
func (visit *visit) change(entity, id string, changes store.Changes, write func(*store.Tx) error) error {
	return visit.changeNamed(entity, func() string { return id }, changes, write)
}

// changeNamed is for new records, whose ID is known after the write.
func (visit *visit) changeNamed(entity string, id func() string, changes store.Changes, write func(*store.Tx) error) error {
	return visit.database.Write(visit.ctx(), func(tx *store.Tx) error {
		if err := write(tx); err != nil {
			return err
		}
		return tx.Audit(store.Event{Actor: visit.who.Actor, Action: visit.action, EntityType: entity, EntityID: id(), Outcome: store.OutcomeSuccess, Changes: changes})
	})
}

func set(value any) store.Change             { return store.Change{After: value} }
func changed(before, after any) store.Change { return store.Change{Before: before, After: after} }

// redirect sends the person to a page with a short confirmation.
func (visit *visit) redirect(path, message string) error {
	if message != "" {
		separator := "?"
		if strings.Contains(path, "?") {
			separator = "&"
		}
		path += separator + url.Values{"done": {message}}.Encode()
	}
	http.Redirect(visit.w, visit.r, path, http.StatusSeeOther)
	return nil
}

func (visit *visit) pathID(name string) (int64, error) {
	id, err := strconv.ParseInt(visit.r.PathValue(name), 10, 64)
	if err != nil || id <= 0 {
		return 0, store.ErrNotFound
	}
	return id, nil
}

func (visit *visit) form(name string) string {
	return strings.TrimSpace(visit.r.PostForm.Get(name))
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Cache-Control", "no-store")
		writer.Header().Set("Content-Security-Policy", "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'")
		writer.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		writer.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		writer.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		writer.Header().Set("Referrer-Policy", "no-referrer")
		writer.Header().Set("X-Content-Type-Options", "nosniff")
		writer.Header().Set("X-Frame-Options", "DENY")
		if request.TLS != nil {
			writer.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(writer, request)
	})
}
