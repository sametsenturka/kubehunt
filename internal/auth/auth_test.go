package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/sametsenturka/kubehunt/internal/store"
)

func TestRolesAndScopes(t *testing.T) {
	person := func(bindings ...store.Binding) *Principal { return &Principal{Bindings: bindings} }
	table := map[store.Role][]bool{
		store.RoleViewer:  {true, false, false, false, false, false, false, false},
		store.RoleAnalyst: {true, true, true, true, false, false, false, false},
		store.RoleAdmin:   {true, true, true, true, true, true, true, true},
	}
	for role, allowed := range table {
		for index, permission := range Grantable {
			if got := person(store.Binding{Role: role}).Can(permission); got != allowed[index] {
				t.Errorf("%s can %s = %v, want %v", role, permission, got, allowed[index])
			}
		}
	}
	var nobody *Principal
	if nobody.Can(View) || nobody.Can(SignedIn) || !nobody.Can(Public) || person().Can(View) {
		t.Error("a request without a role was allowed")
	}
	scoped := person(store.Binding{Role: store.RoleAdmin, Namespaces: []string{"shop"}})
	if !scoped.Can(Triage) || scoped.Can(Administer) || scoped.Can(Audit) || scoped.Can(Ingest) || scoped.Can(Scan) {
		t.Error("a scoped role can change the whole console")
	}
	both := person(store.Binding{Role: store.RoleViewer}, store.Binding{Role: store.RoleAnalyst, Teams: []string{"store"}})
	if !both.Access(View).All || both.Access(Triage).All || !both.Access(Triage).Allows("any", "store") || both.Access(Triage).Allows("any", "other") {
		t.Error("the scopes of two roles were mixed up")
	}
	key := &Principal{Bindings: []store.Binding{{Role: store.RoleAdmin}}, KeyScopes: []Permission{View}}
	if !key.Can(View) || key.Can(Triage) || key.Can(SignedIn) {
		t.Error("the scope of the API key does not limit its owner")
	}
}

func TestPasswords(t *testing.T) {
	if CheckPassword("too short") == nil || CheckPassword(strings.Repeat("ü", 15)) != nil || CheckPassword(strings.Repeat("a", 257)) == nil {
		t.Error("the length rule is wrong")
	}
	hash, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Errorf("hash = %s", hash)
	}
	if matches, outdated, err := VerifyPassword("correct horse battery", hash); !matches || outdated || err != nil {
		t.Errorf("right password: %v %v %v", matches, outdated, err)
	}
	if matches, _, _ := VerifyPassword("wrong horse battery", hash); matches {
		t.Error("a wrong password matches")
	}
	weak := "$argon2id$v=19$m=8,t=1,p=1$c29tZXNhbHQ$" // The hash part is irrelevant for the parameter check.
	if _, outdated, _ := VerifyPassword("x", weak+"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"); !outdated {
		t.Error("weak parameters are not reported")
	}
	for _, damaged := range []string{"", "$argon2i$v=19$m=19456,t=2,p=1$AA$AA", "$argon2id$v=19$m=99999999,t=2,p=1$c29tZXNhbHQ$AAAA", "$argon2id$v=1$x$y$z"} {
		if matches, _, err := VerifyPassword("x", damaged); matches || err == nil {
			t.Errorf("damaged hash %q was accepted", damaged)
		}
	}
}

func TestThrottleSlowsRepeatedFailures(t *testing.T) {
	now := time.Unix(0, 0)
	throttle := NewThrottle()
	throttle.Now = func() time.Time { return now }
	for range freeAttempts - 1 {
		throttle.Fail("account:a", "address:b")
	}
	if throttle.Wait("account:a", "address:b") != 0 {
		t.Error("the free tries are slowed down")
	}
	var previous time.Duration
	for range 15 {
		throttle.Fail("account:a")
		wait := throttle.Wait("account:a", "address:c")
		if wait < previous || wait > longestDelay {
			t.Fatalf("wait went from %s to %s", previous, wait)
		}
		previous = wait
	}
	if previous != longestDelay || throttle.Wait("account:other") != 0 {
		t.Errorf("longest wait = %s", previous)
	}
	throttle.Clear("account:a")
	if throttle.Wait("account:a") != 0 {
		t.Error("a successful sign-in did not clear the failures")
	}
}

// identityProvider is a small OpenID Connect server. Tests change the claims.
type identityProvider struct {
	*httptest.Server
	key, other *rsa.PrivateKey
	claims     map[string]any
	wrongKey   bool
	challenge  string
}

func newIdentityProvider(t *testing.T) *identityProvider {
	t.Helper()
	provider := &identityProvider{}
	provider.key, _ = rsa.GenerateKey(rand.Reader, 2048)
	provider.other, _ = rsa.GenerateKey(rand.Reader, 2048)
	reply := func(w http.ResponseWriter, value any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(value)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, map[string]any{"issuer": provider.URL, "authorization_endpoint": provider.URL + "/authorize", "token_endpoint": provider.URL + "/token", "jwks_uri": provider.URL + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}, "scopes_supported": []string{"openid", "groups"}})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: provider.key.Public(), KeyID: "one", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("code_verifier") == "" {
			t.Error("the request has no PKCE verifier")
		}
		key := provider.key
		if provider.wrongKey {
			key = provider.other
		}
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "one"}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		payload, _ := json.Marshal(provider.claims)
		signed, _ := signer.Sign(payload)
		token, _ := signed.CompactSerialize()
		reply(w, map[string]any{"access_token": "a", "token_type": "Bearer", "id_token": token})
	})
	provider.Server = httptest.NewServer(mux)
	t.Cleanup(provider.Close)
	return provider
}

func TestSingleSignOnChecksTheAnswer(t *testing.T) {
	provider := newIdentityProvider(t)
	login, err := NewOIDC(t.Context(), OIDCConfig{Issuer: provider.URL, ClientID: "kubehunt", RedirectURL: "https://kubehunt.test/auth/callback"}, provider.Client())
	if err != nil {
		t.Fatal(err)
	}
	attempt := func(change func(claims map[string]any), alter func(browser, state *string)) (Identity, string, error) {
		t.Helper()
		address, browser, err := login.Start("/findings")
		if err != nil {
			t.Fatal(err)
		}
		parsed, _ := url.Parse(address)
		query := parsed.Query()
		if query.Get("code_challenge_method") != "S256" || !strings.Contains(query.Get("scope"), "groups") {
			t.Errorf("authorization address = %s", address)
		}
		provider.claims = map[string]any{"iss": provider.URL, "aud": "kubehunt", "sub": "42", "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(), "nonce": query.Get("nonce"), "preferred_username": "ada", "groups": []string{"sec", "dev", "sec"}}
		if change != nil {
			change(provider.claims)
		}
		state := query.Get("state")
		if alter != nil {
			alter(&browser, &state)
		}
		return login.Finish(t.Context(), browser, state, "code")
	}
	identity, next, err := attempt(nil, nil)
	if err != nil || identity.Username != "ada" || identity.Subject != "42" || strings.Join(identity.Groups, " ") != "dev sec" || next != "/findings" {
		t.Fatalf("identity = %+v, next = %q, error = %v", identity, next, err)
	}
	for name, change := range map[string]func(map[string]any){
		"nonce":    func(claims map[string]any) { claims["nonce"] = "other" },
		"audience": func(claims map[string]any) { claims["aud"] = "other" },
		"issuer":   func(claims map[string]any) { claims["iss"] = "https://other.test" },
		"expired":  func(claims map[string]any) { claims["exp"] = time.Now().Add(-time.Hour).Unix() },
	} {
		if _, _, err := attempt(change, nil); err == nil {
			t.Errorf("a token with a wrong %s was accepted", name)
		}
	}
	if _, _, err := attempt(nil, func(_, state *string) { *state = "other" }); err == nil {
		t.Error("a wrong state was accepted")
	}
	if _, _, err := attempt(nil, func(browser, _ *string) { *browser = "other" }); err == nil {
		t.Error("an answer from another browser was accepted")
	}
	provider.wrongKey = true
	if _, _, err := attempt(nil, nil); err == nil {
		t.Error("a token with a wrong signature was accepted")
	}
}
