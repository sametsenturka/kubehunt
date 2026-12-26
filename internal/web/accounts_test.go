package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/sametsenturka/kubehunt/internal/ai"
	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/store"
)

const testPassword = "correct horse battery"

// testHash is the hash of testPassword. Hashing takes long on purpose.
var testHash = func() string {
	hash, err := auth.HashPassword(testPassword)
	if err != nil {
		panic(err)
	}
	return hash
}()

// person sends requests like the browser of one signed-in user.
type person struct {
	*console
	id           int64
	cookie, csrf string
	// key replaces the cookie with an API key.
	key string
}

// newAccounts returns a console with accounts, and people with the given roles.
func newAccounts(t testing.TB, bindings map[string]store.Binding) (*console, map[string]*person) {
	t.Helper()
	return newAccountsIn(t, "", bindings)
}

func newAccountsIn(t testing.TB, directory string, bindings map[string]store.Binding) (*console, map[string]*person) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	database, err := store.Open(ctx, directory)
	if err != nil {
		t.Fatal(err)
	}
	console, err := newConsole(ctx, database, ai.NewOpenAICompatibleClient())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		console.scans.Wait()
		_ = database.Close()
	})
	people := map[string]*person{}
	for name, binding := range bindings {
		people[name] = console.join(t, name, binding)
	}
	if console.signIn, err = newSignIn(ctx, console, Options{}); err != nil {
		t.Fatal(err)
	}
	return console, people
}

func (console *console) join(t testing.TB, name string, binding store.Binding) *person {
	t.Helper()
	result := &person{console: console}
	if err := console.database.Write(t.Context(), func(tx *store.Tx) (err error) {
		result.id, err = tx.CreateUser(store.User{Username: name, PasswordHash: testHash, Bindings: []store.Binding{binding}})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	result.enter(t)
	return result
}

// enter starts a new session.
func (person *person) enter(t testing.TB) {
	t.Helper()
	token, hash, err := auth.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	person.cookie, person.csrf = token, "csrf-"+token
	if err := person.database.Write(t.Context(), func(tx *store.Tx) error {
		return tx.CreateSession(store.Session{Hash: hash, UserID: person.id, CSRF: person.csrf})
	}); err != nil {
		t.Fatal(err)
	}
}

func (person *person) send(method, path, contentType, body string, headers ...string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	if person.key != "" {
		request.Header.Set("Authorization", "Bearer "+person.key)
	} else if person.cookie != "" {
		request.AddCookie(&http.Cookie{Name: sessionCookie, Value: person.cookie})
		request.Header.Set("X-CSRF-Token", person.csrf)
	}
	for index := 0; index+1 < len(headers); index += 2 {
		request.Header.Set(headers[index], headers[index+1])
	}
	answer := httptest.NewRecorder()
	person.handler.ServeHTTP(answer, request)
	return answer
}

func (person *person) get(path string) *httptest.ResponseRecorder {
	return person.send(http.MethodGet, path, "", "")
}

func (person *person) post(path string, values url.Values) *httptest.ResponseRecorder {
	form := url.Values{"csrf_token": {person.csrf}}
	for name, value := range values {
		form[name] = value
	}
	return person.send(http.MethodPost, path, "application/x-www-form-urlencoded", form.Encode())
}

func (person *person) json(method, path, body string, headers ...string) *httptest.ResponseRecorder {
	return person.send(method, path, "application/json", body, headers...)
}

// withKey returns the same person with a new API key.
func (person *person) withKey(t testing.TB, scopes ...string) *person {
	t.Helper()
	token, _, err := auth.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	secret := keyPrefix + token
	if err := person.database.Write(t.Context(), func(tx *store.Tx) error {
		_, err := tx.CreateAPIKey(store.APIKey{Hash: auth.HashToken(secret), Prefix: secret[:12], Name: "test", UserID: person.id, Scopes: scopes, ExpiresAt: person.now().AddDate(0, 0, 90)})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	other := *person
	other.key = secret
	return &other
}
