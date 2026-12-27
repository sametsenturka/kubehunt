package web

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/store"
)

const (
	sessionCookie = "__Host-kubehunt"
	loginCookie   = "__Host-kubehunt-login"
	oidcCookie    = "__Host-kubehunt-oidc"
	idleLimit     = 30 * time.Minute
	totalLimit    = 8 * time.Hour
	touchInterval = time.Minute
	keyPrefix     = "khp_"
	// background marks requests that the page sends by itself. They do not keep
	// a session alive.
	background = "X-Kubehunt-Background"
)

// signIn is the configuration of a console with accounts.
type signIn struct {
	oidc      *auth.OIDC
	passwords bool
	throttle  *auth.Throttle
	// decoy is checked for unknown names, so that the answer takes as long as
	// for a known one.
	decoy string
}

func newSignIn(ctx context.Context, console *console, options Options) (*signIn, error) {
	result := &signIn{passwords: !options.DisablePasswordSignIns, throttle: auth.NewThrottle()}
	secret, _, err := auth.NewToken()
	if err != nil {
		return nil, err
	}
	if result.decoy, err = auth.HashPassword(secret); err != nil {
		return nil, err
	}
	if options.ExternalURL != "" {
		if err := console.origins.AddTrustedOrigin(strings.TrimSuffix(options.ExternalURL, "/")); err != nil {
			return nil, err
		}
	}
	if options.OIDC.Issuer != "" {
		config := options.OIDC
		config.RedirectURL = strings.TrimSuffix(options.ExternalURL, "/") + "/login/callback"
		if options.ExternalURL == "" {
			return nil, errors.New("single sign-on needs --external-url")
		}
		if result.oidc, err = auth.NewOIDC(ctx, config, nil); err != nil {
			return nil, err
		}
		if err := console.mapGroups(ctx, options.OIDCGroups); err != nil {
			return nil, err
		}
	} else if !result.passwords {
		return nil, errors.New("password sign-in is off and no identity provider is set, so nobody could sign in")
	}
	users, err := console.database.Users(ctx)
	if err != nil {
		return nil, err
	}
	if len(users) == 0 && result.oidc == nil {
		return nil, errors.New("there is no user yet; create the first administrator with: kubehunt user create NAME --role admin")
	}
	return result, nil
}

// mapGroups adds the group roles of the command line. Roles that an
// administrator added in the console stay.
func (console *console) mapGroups(ctx context.Context, groups map[string]store.Role) error {
	existing, err := console.database.GroupBindings(ctx)
	if err != nil {
		return err
	}
	return console.database.Write(ctx, func(tx *store.Tx) error {
		for group, role := range groups {
			if slices.ContainsFunc(existing, func(binding store.Binding) bool {
				return binding.Group == group && binding.Role == role && !binding.Scoped()
			}) {
				continue
			}
			if _, err := tx.AddGroupBinding(store.Binding{Group: group, Role: role}); err != nil {
				return err
			}
		}
		return nil
	})
}

// identify finds out who sent the request. An unknown sender has no principal.
func (visit *visit) identify() error {
	if visit.r.URL.Query().Has("api_key") || visit.r.URL.Query().Has("access_token") {
		return refuse(http.StatusBadRequest, "Send the API key in the Authorization header. An address ends up in logs.")
	}
	if header := visit.r.Header.Get("Authorization"); header != "" {
		return visit.identifyKey(header)
	}
	if visit.signIn == nil {
		visit.who = visit.local
		return nil
	}
	cookie, err := visit.r.Cookie(sessionCookie)
	if err != nil {
		return nil
	}
	hash := auth.HashToken(cookie.Value)
	session, err := visit.database.Session(visit.ctx(), hash)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	} else if err != nil {
		return err
	}
	if visit.now.Sub(session.CreatedAt) > totalLimit || visit.now.Sub(session.LastSeen) > idleLimit {
		return visit.database.Write(visit.ctx(), func(tx *store.Tx) error { return tx.EndSession(hash) })
	}
	user, err := visit.database.User(visit.ctx(), session.UserID)
	if err != nil {
		return err
	}
	if user.Disabled {
		return nil
	}
	if visit.now.Sub(session.LastSeen) > touchInterval && visit.r.Header.Get(background) == "" {
		if err := visit.database.TouchSession(visit.ctx(), hash); err != nil {
			return err
		}
	}
	if visit.who, err = visit.principal(user); err != nil {
		return err
	}
	visit.who.CSRF, visit.who.Session = session.CSRF, hash
	return nil
}

// principal joins the roles of a person with the roles of their groups.
func (visit *visit) principal(user store.User) (*auth.Principal, error) {
	bindings := slices.Clone(user.Bindings)
	if len(user.Groups) > 0 {
		groups, err := visit.database.GroupBindings(visit.ctx())
		if err != nil {
			return nil, err
		}
		for _, binding := range groups {
			if slices.Contains(user.Groups, binding.Group) {
				bindings = append(bindings, binding)
			}
		}
	}
	return &auth.Principal{Actor: store.Actor{Type: "user", ID: fmt.Sprint(user.ID), Name: user.Username}, UserID: user.ID, Username: user.Username, Bindings: bindings, Teams: user.Teams}, nil
}

func (visit *visit) identifyKey(header string) error {
	invalid := refuse(http.StatusUnauthorized, "The API key is not valid. It may have expired, or someone revoked it.")
	token, found := strings.CutPrefix(header, "Bearer ")
	if !found || !strings.HasPrefix(token, keyPrefix) {
		return invalid
	}
	if !visit.api() && visit.r.URL.Path != "/metrics" {
		return refuse(http.StatusForbidden, "API keys work only for addresses under %s and for /metrics.", apiPrefix)
	}
	key, err := visit.database.APIKeyByHash(visit.ctx(), auth.HashToken(token))
	if errors.Is(err, store.ErrNotFound) {
		return invalid
	} else if err != nil {
		return err
	}
	if !key.RevokedAt.IsZero() || !visit.now.Before(key.ExpiresAt) {
		return invalid
	}
	principal := auth.Local()
	if key.UserID != 0 {
		user, err := visit.database.User(visit.ctx(), key.UserID)
		if err != nil || user.Disabled {
			return invalid
		}
		if principal, err = visit.principal(user); err != nil {
			return err
		}
	} else if visit.signIn != nil {
		// A key from the time without accounts has no owner whose role counts.
		return invalid
	}
	principal.Actor = store.Actor{Type: "api_key", ID: fmt.Sprint(key.ID), Name: key.Owner + "/" + key.Name}
	principal.KeyID, principal.KeyScopes = key.ID, []auth.Permission{}
	for _, scope := range key.Scopes {
		principal.KeyScopes = append(principal.KeyScopes, auth.Permission(scope))
	}
	// An API server sends many small batches. The service of the audit logs has a
	// limit of its own, which counts events.
	if wait := visit.limits.take(key.ID, visit.now); wait > 0 && !strings.HasPrefix(visit.r.URL.Path, ingestPrefix) {
		seconds := int(wait/time.Second) + 1
		visit.w.Header().Set("Retry-After", fmt.Sprint(seconds))
		return refuse(http.StatusTooManyRequests, "This key sent more than %d requests in a minute. Try again in %s.", requestsPerMinute, plural(seconds, "second"))
	}
	if visit.now.Sub(key.LastUsed) > touchInterval {
		if err := visit.database.TouchAPIKey(visit.ctx(), key.ID); err != nil {
			return err
		}
	}
	visit.who = principal
	return nil
}

type loginView struct {
	Token, Next, Username, Provider, Message string
	Passwords                                bool
}

// safePath accepts only an address inside the console.
func safePath(address string) string {
	parsed, err := url.Parse(address)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || !strings.HasPrefix(parsed.Path, "/") || path.Clean(parsed.Path) != parsed.Path || strings.ContainsAny(address, "\\\r\n") {
		return "/"
	}
	return (&url.URL{Path: parsed.Path, RawQuery: parsed.Query().Encode()}).String()
}

func (visit *visit) setCookie(name, value string, lifetime time.Duration, mode http.SameSite) {
	age := int(lifetime / time.Second)
	if value == "" {
		age = -1
	}
	http.SetCookie(visit.w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: age, Secure: true, HttpOnly: true, SameSite: mode})
}

func (visit *visit) showLogin(status int, view loginView) error {
	token, _, err := auth.NewToken()
	if err != nil {
		return err
	}
	visit.setCookie(loginCookie, token, time.Hour, http.SameSiteStrictMode)
	view.Token, view.Passwords = token, visit.signIn.passwords
	if visit.signIn.oidc != nil {
		view.Provider = visit.signIn.oidc.Name()
	}
	visit.write(status, "login.html", view)
	return nil
}

func (visit *visit) handleLoginPage() error {
	next := safePath(visit.r.URL.Query().Get("next"))
	if visit.who != nil {
		return visit.redirect(next, "")
	}
	return visit.showLogin(http.StatusOK, loginView{Next: next, Message: map[string]string{
		"out": "You are signed out.", "provider": "The identity provider did not confirm the sign-in. Try again.", "role": "You have no role in KubeHunt yet. Ask an administrator to give your group or account a role.",
	}[visit.r.URL.Query().Get("reason")]})
}

func (visit *visit) handleLogin() error {
	if visit.signIn == nil || !visit.signIn.passwords {
		return store.ErrNotFound
	}
	name, password, next := visit.form("username"), visit.r.PostForm.Get("password"), safePath(visit.r.PostForm.Get("next"))
	keys := []string{"account:" + strings.ToLower(name), "address:" + clientAddress(visit.r)}
	if wait := visit.signIn.throttle.Wait(keys...); wait > 0 {
		seconds := int(wait/time.Second) + 1
		visit.w.Header().Set("Retry-After", fmt.Sprint(seconds))
		return visit.showLogin(http.StatusTooManyRequests, loginView{Next: next, Username: name, Message: fmt.Sprintf("Too many failed tries. Try again in %s.", plural(seconds, "second"))})
	}
	user, err := visit.database.UserByName(visit.ctx(), name)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	hash := user.PasswordHash
	if hash == "" {
		hash = visit.signIn.decoy
	}
	matches, outdated, err := auth.VerifyPassword(password, hash)
	if err != nil {
		return err
	}
	if !matches || user.ID == 0 || user.PasswordHash == "" || user.Disabled {
		visit.signIn.throttle.Fail(keys...)
		actor := store.Actor{Type: "anonymous", Name: "anonymous", Address: clientAddress(visit.r), RequestID: visit.id}
		// The name is not stored, because people sometimes type a password there.
		if err := visit.database.Audit(visit.ctx(), store.Event{Actor: actor, Action: "session.login", EntityType: "user", EntityID: knownID(user), Outcome: store.OutcomeFailure}); err != nil {
			return err
		}
		return visit.showLogin(http.StatusUnauthorized, loginView{Next: next, Username: name, Message: "The user name or the password is wrong."})
	}
	visit.signIn.throttle.Clear(keys[0])
	if outdated {
		if fresh, err := auth.HashPassword(password); err == nil {
			if err := visit.database.Write(visit.ctx(), func(tx *store.Tx) error { return tx.UpgradePassword(user.ID, fresh) }); err != nil {
				return err
			}
		}
	}
	return visit.open(user, next)
}

func knownID(user store.User) string {
	if user.ID == 0 {
		return "unknown"
	}
	return fmt.Sprint(user.ID)
}

// open starts a session with a new token, so an older token cannot be reused.
func (visit *visit) open(user store.User, next string) error {
	token, hash, err := auth.NewToken()
	if err != nil {
		return err
	}
	csrf, _, err := auth.NewToken()
	if err != nil {
		return err
	}
	agent := visit.r.UserAgent()
	actor := store.Actor{Type: "user", ID: fmt.Sprint(user.ID), Name: user.Username, Address: clientAddress(visit.r), RequestID: visit.id}
	if err := visit.database.Write(visit.ctx(), func(tx *store.Tx) error {
		if visit.who != nil && visit.who.Session != nil {
			if err := tx.EndSession(visit.who.Session); err != nil {
				return err
			}
		}
		if err := tx.CreateSession(store.Session{Hash: hash, UserID: user.ID, CSRF: csrf, Address: actor.Address, Agent: agent[:min(len(agent), 200)]}); err != nil {
			return err
		}
		return tx.Audit(store.Event{Actor: actor, Action: "session.login", EntityType: "user", EntityID: actor.ID, Outcome: store.OutcomeSuccess})
	}); err != nil {
		return err
	}
	visit.setCookie(loginCookie, "", 0, http.SameSiteStrictMode)
	visit.setCookie(sessionCookie, token, totalLimit, http.SameSiteLaxMode)
	return visit.redirect(next, "")
}

func (visit *visit) handleLogout() error {
	if visit.who.Session == nil {
		return visit.redirect("/", "")
	}
	if err := visit.change("user", visit.who.Actor.ID, nil, func(tx *store.Tx) error { return tx.EndSession(visit.who.Session) }); err != nil {
		return err
	}
	visit.setCookie(sessionCookie, "", 0, http.SameSiteLaxMode)
	return visit.redirect("/login?reason=out", "")
}

func (visit *visit) handleProviderStart() error {
	if visit.signIn == nil || visit.signIn.oidc == nil {
		return store.ErrNotFound
	}
	address, browser, err := visit.signIn.oidc.Start(safePath(visit.r.URL.Query().Get("next")))
	if err != nil {
		return refuse(http.StatusServiceUnavailable, "Too many sign-ins are in progress. Try again in a few minutes.")
	}
	// The answer comes from another site, so a strict cookie would be missing.
	visit.setCookie(oidcCookie, browser, 10*time.Minute, http.SameSiteLaxMode)
	http.Redirect(visit.w, visit.r, address, http.StatusSeeOther)
	return nil
}

func (visit *visit) handleProviderAnswer() error {
	if visit.signIn == nil || visit.signIn.oidc == nil {
		return store.ErrNotFound
	}
	visit.setCookie(oidcCookie, "", 0, http.SameSiteLaxMode)
	cookie, err := visit.r.Cookie(oidcCookie)
	if err != nil {
		return visit.redirect("/login?reason=provider", "")
	}
	values := visit.r.URL.Query()
	identity, next, err := visit.signIn.oidc.Finish(visit.ctx(), cookie.Value, values.Get("state"), values.Get("code"))
	if err != nil {
		slog.Warn("single sign-on failed", "request_id", visit.id, "error", err)
		actor := store.Actor{Type: "anonymous", Name: "anonymous", Address: clientAddress(visit.r), RequestID: visit.id}
		if err := visit.database.Audit(visit.ctx(), store.Event{Actor: actor, Action: "session.login", EntityType: "user", EntityID: "unknown", Outcome: store.OutcomeFailure}); err != nil {
			return err
		}
		return visit.redirect("/login?reason=provider", "")
	}
	user, err := visit.provision(identity)
	if err != nil {
		return err
	}
	principal, err := visit.principal(user)
	if err != nil {
		return err
	}
	if user.Disabled || !principal.Can(auth.View) {
		actor := store.Actor{Type: "user", ID: fmt.Sprint(user.ID), Name: user.Username, Address: clientAddress(visit.r), RequestID: visit.id}
		if err := visit.database.Audit(visit.ctx(), store.Event{Actor: actor, Action: "session.login", EntityType: "user", EntityID: actor.ID, Outcome: store.OutcomeDenied}); err != nil {
			return err
		}
		return visit.redirect("/login?reason=role", "")
	}
	return visit.open(user, next)
}

// provision finds or creates the account of a person from the identity
// provider. The issuer and the subject identify the person, never the name.
func (visit *visit) provision(identity auth.Identity) (store.User, error) {
	user, err := visit.database.UserByIdentity(visit.ctx(), identity.Issuer, identity.Subject)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return user, err
	}
	id := user.ID
	if id == 0 {
		name := identity.Username
		for suffix := 2; ; suffix++ {
			if _, err := visit.database.UserByName(visit.ctx(), name); errors.Is(err, store.ErrNotFound) {
				break
			} else if err != nil {
				return user, err
			}
			name = fmt.Sprintf("%s-%d", identity.Username, suffix)
		}
		actor := store.System
		actor.Address, actor.RequestID = clientAddress(visit.r), visit.id
		err = visit.database.Write(visit.ctx(), func(tx *store.Tx) (err error) {
			if id, err = tx.CreateUser(store.User{Username: name, DisplayName: identity.DisplayName, Issuer: identity.Issuer, Subject: identity.Subject, Groups: identity.Groups}); err != nil {
				return err
			}
			return tx.Audit(store.Event{Actor: actor, Action: "user.create", EntityType: "user", EntityID: fmt.Sprint(id), Outcome: store.OutcomeSuccess, Changes: store.Changes{"username": set(name), "groups": set(identity.Groups)}})
		})
	} else if !slices.Equal(user.Groups, identity.Groups) {
		err = visit.database.Write(visit.ctx(), func(tx *store.Tx) error { return tx.SetGroups(id, identity.Groups) })
	} else {
		err = nil
	}
	if err != nil {
		return user, err
	}
	return visit.database.User(visit.ctx(), id)
}

// CreateUser adds an account from the command line, before anybody can sign in.
func CreateUser(ctx context.Context, directory, name, password string, role store.Role) error {
	if err := checkUsername(name); err != nil {
		return err
	}
	if err := auth.CheckPassword(password); err != nil {
		return err
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return err
	}
	database, err := store.Open(ctx, directory)
	if err != nil {
		return err
	}
	defer database.Close()
	return database.Write(ctx, func(tx *store.Tx) error {
		id, err := tx.CreateUser(store.User{Username: name, PasswordHash: hash, Bindings: []store.Binding{{Role: role}}})
		if err != nil {
			return err
		}
		return tx.Audit(store.Event{Actor: store.Actor{Type: "system", ID: "cli", Name: "command line"}, Action: "user.create", EntityType: "user", EntityID: fmt.Sprint(id), Outcome: store.OutcomeSuccess, Changes: store.Changes{"username": set(name), "role": set(string(role))}})
	})
}

// VerifyAudit checks the chain of audit records and explains the result.
func VerifyAudit(ctx context.Context, directory string, output io.Writer) error {
	database, err := store.Open(ctx, directory)
	if err != nil {
		return err
	}
	defer database.Close()
	report, err := database.VerifyAudit(ctx)
	if err != nil {
		return err
	}
	if report.Broken != 0 {
		return fmt.Errorf("the audit records are not intact: record %d %s", report.Broken, report.Reason)
	}
	_, err = fmt.Fprintf(output, "The chain of %s is intact.\n", plural(int(report.Checked), "audit record"))
	return err
}

func checkUsername(name string) error {
	if name == "" || len(name) > 100 || strings.TrimSpace(name) != name || strings.ContainsAny(name, "\r\n\t<>\"") {
		return errors.New("a user name needs 1 to 100 characters without line breaks, quotes, or angle brackets")
	}
	return nil
}
