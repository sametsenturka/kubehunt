package auth

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	flowLifetime = 10 * time.Minute
	maxFlows     = 10000
)

// OIDCConfig describes the identity provider.
type OIDCConfig struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	// GroupsClaim names the claim with the groups of the person.
	GroupsClaim string
	Name        string
}

// Identity is what the identity provider confirmed about a person.
type Identity struct {
	Issuer, Subject, Username, DisplayName string
	Groups                                 []string
}

// OIDC signs people in with the authorization code flow and PKCE.
type OIDC struct {
	config   OIDCConfig
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
	client   *http.Client
	now      func() time.Time

	mu    sync.Mutex
	flows map[string]flow
}

type flow struct {
	state, nonce, verifier, next string
	started                      time.Time
}

// NewOIDC reads the settings of the identity provider from its issuer address.
func NewOIDC(ctx context.Context, config OIDCConfig, client *http.Client) (*OIDC, error) {
	if config.Issuer == "" || config.ClientID == "" || config.RedirectURL == "" {
		return nil, errors.New("single sign-on needs an issuer, a client ID, and an external URL")
	}
	if config.GroupsClaim == "" {
		config.GroupsClaim = "groups"
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, client), config.Issuer)
	if err != nil {
		return nil, fmt.Errorf("contact identity provider: %w", err)
	}
	scopes := []string{oidc.ScopeOpenID, "profile", "email"}
	var supported struct {
		Scopes []string `json:"scopes_supported"`
	}
	// Some providers reject a scope that they do not know.
	if provider.Claims(&supported) == nil && slices.Contains(supported.Scopes, "groups") {
		scopes = append(scopes, "groups")
	}
	return &OIDC{
		config:   config,
		oauth:    oauth2.Config{ClientID: config.ClientID, ClientSecret: config.ClientSecret, Endpoint: provider.Endpoint(), RedirectURL: config.RedirectURL, Scopes: scopes},
		verifier: provider.VerifierContext(oidc.ClientContext(context.WithoutCancel(ctx), client), &oidc.Config{ClientID: config.ClientID}),
		client:   client,
		now:      time.Now,
		flows:    map[string]flow{},
	}, nil
}

// Name is the label of the sign-in button.
func (provider *OIDC) Name() string {
	if provider.config.Name != "" {
		return provider.config.Name
	}
	return "single sign-on"
}

// Start returns the address of the identity provider and a token that ties the
// answer to this browser.
func (provider *OIDC) Start(next string) (address, browser string, err error) {
	var tokens [3]string
	for index := range tokens {
		if tokens[index], _, err = NewToken(); err != nil {
			return "", "", err
		}
	}
	item := flow{state: tokens[1], nonce: tokens[2], verifier: oauth2.GenerateVerifier(), next: next, started: provider.now()}
	provider.mu.Lock()
	defer provider.mu.Unlock()
	for key, other := range provider.flows {
		if provider.now().Sub(other.started) > flowLifetime {
			delete(provider.flows, key)
		}
	}
	if len(provider.flows) >= maxFlows {
		return "", "", errors.New("too many sign-ins are in progress")
	}
	provider.flows[tokens[0]] = item
	return provider.oauth.AuthCodeURL(item.state, oidc.Nonce(item.nonce), oauth2.S256ChallengeOption(item.verifier)), tokens[0], nil
}

// Finish checks the answer of the identity provider. Each sign-in can be
// finished once.
func (provider *OIDC) Finish(ctx context.Context, browser, state, code string) (Identity, string, error) {
	provider.mu.Lock()
	item, found := provider.flows[browser]
	delete(provider.flows, browser)
	provider.mu.Unlock()
	if !found || provider.now().Sub(item.started) > flowLifetime {
		return Identity{}, "", errors.New("the sign-in expired")
	}
	if subtle.ConstantTimeCompare([]byte(item.state), []byte(state)) != 1 {
		return Identity{}, "", errors.New("the state does not match")
	}
	ctx = oidc.ClientContext(ctx, provider.client)
	token, err := provider.oauth.Exchange(ctx, code, oauth2.VerifierOption(item.verifier))
	if err != nil {
		return Identity{}, "", fmt.Errorf("exchange the code: %w", err)
	}
	raw, _ := token.Extra("id_token").(string)
	if raw == "" {
		return Identity{}, "", errors.New("the answer has no ID token")
	}
	// Verify checks the signature, the issuer, the audience, and the lifetime.
	idToken, err := provider.verifier.Verify(ctx, raw)
	if err != nil {
		return Identity{}, "", fmt.Errorf("check the ID token: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(item.nonce)) != 1 {
		return Identity{}, "", errors.New("the nonce does not match")
	}
	var claims map[string]any
	if err := idToken.Claims(&claims); err != nil {
		return Identity{}, "", fmt.Errorf("read the ID token: %w", err)
	}
	return Identity{
		Issuer: idToken.Issuer, Subject: idToken.Subject, Username: username(claims, idToken.Subject), DisplayName: text(claims["name"]), Groups: groups(claims[provider.config.GroupsClaim]),
	}, item.next, nil
}

func text(value any) string {
	result, _ := value.(string)
	return strings.TrimSpace(result)
}

// username prefers a readable name. The subject identifies the person, so a
// name that someone else chose cannot take over an account.
func username(claims map[string]any, subject string) string {
	if name := text(claims["preferred_username"]); name != "" {
		return name
	}
	if verified, _ := claims["email_verified"].(bool); verified && text(claims["email"]) != "" {
		return text(claims["email"])
	}
	return subject
}

func groups(value any) []string {
	var result []string
	switch value := value.(type) {
	case string:
		result = append(result, value)
	case []any:
		for _, item := range value {
			if name := text(item); name != "" {
				result = append(result, name)
			}
		}
	}
	slices.Sort(result)
	return slices.Compact(result)
}
