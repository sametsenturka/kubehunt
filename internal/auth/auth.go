// Package auth decides who a person is and what they can do.
package auth

import (
	"fmt"
	"slices"

	"github.com/sametsenturka/kubehunt/internal/store"
)

// Permission is one kind of action. Every route of the console names one.
type Permission string

const (
	// Public routes work without a sign-in.
	Public Permission = "public"
	// SignedIn routes need a person, but no role.
	SignedIn Permission = "signed-in"
	// View shows findings, dashboards, and reports.
	View Permission = "view"
	// Scan starts scans and verifies attack paths.
	Scan Permission = "scan"
	// Report schedules reports and sends them to people.
	Report Permission = "report"
	// Triage changes the status and owner of findings, cases, and own dashboards.
	Triage Permission = "triage"
	// Configure changes rules, monitors, targets, and automation.
	Configure Permission = "configure"
	// Administer changes users, integrations, clusters, and retention.
	Administer Permission = "administer"
	// Audit shows the audit records.
	Audit Permission = "audit"
	// Ingest sends the audit log of a cluster. It is a permission of its own, so
	// that the key on a control plane can do nothing else.
	Ingest Permission = "ingest"
)

// Grantable lists the permissions that a role or an API key can have.
var Grantable = []Permission{View, Scan, Triage, Report, Configure, Administer, Audit, Ingest}

var rolePermissions = map[store.Role][]Permission{
	store.RoleViewer:  {View},
	store.RoleAnalyst: {View, Scan, Triage, Report},
	store.RoleAdmin:   Grantable,
}

// wide permissions affect the whole console, so a role with a namespace or team
// scope never grants them.
var wide = []Permission{Scan, Configure, Administer, Audit, Ingest}

// ParseRole rejects names that are not roles.
func ParseRole(name string) (store.Role, error) {
	if role := store.Role(name); slices.Contains(store.Roles, role) {
		return role, nil
	}
	return "", fmt.Errorf("role %q is not one of viewer, analyst, or admin", name)
}

func grants(binding store.Binding, permission Permission) bool {
	return slices.Contains(rolePermissions[binding.Role], permission) && !(binding.Scoped() && slices.Contains(wide, permission))
}

// Principal is who sent a request.
type Principal struct {
	Actor  store.Actor
	UserID int64
	// Username is the person, also behind an API key. It is empty without accounts.
	Username string
	Bindings []store.Binding
	Teams    []string
	// KeyScopes limits an API key. It is nil for a person in a browser.
	KeyScopes []Permission
	KeyID     int64
	// CSRF is the token that every form of this session must send back.
	CSRF string
	// Session is the hash of the session token, or nil.
	Session []byte
}

// Local is the only person of a console that runs without sign-in.
func Local() *Principal {
	return &Principal{Actor: store.Actor{Type: "local", ID: "local", Name: "local"}, Bindings: []store.Binding{{Role: store.RoleAdmin}}}
}

// Can reports whether the principal has a permission. The default is no.
func (principal *Principal) Can(permission Permission) bool {
	switch {
	case permission == Public:
		return true
	case principal == nil:
		return false
	case permission == SignedIn:
		return principal.KeyScopes == nil
	case principal.KeyScopes != nil && !slices.Contains(principal.KeyScopes, permission):
		return false
	}
	return slices.ContainsFunc(principal.Bindings, func(binding store.Binding) bool { return grants(binding, permission) })
}

// Access returns the data that the principal can use with a permission.
func (principal *Principal) Access(permission Permission) store.Access {
	if !principal.Can(permission) {
		return store.Access{}
	}
	var access store.Access
	for _, binding := range principal.Bindings {
		if !grants(binding, permission) {
			continue
		}
		if !binding.Scoped() {
			return store.Everything
		}
		access.Grants = append(access.Grants, store.Grant{Namespaces: binding.Namespaces, Teams: binding.Teams})
	}
	return access
}

// Role returns the most powerful role, for display.
func (principal *Principal) Role() store.Role {
	var best store.Role
	for _, binding := range principal.Bindings {
		if best == "" || slices.Index(store.Roles, binding.Role) > slices.Index(store.Roles, best) {
			best = binding.Role
		}
	}
	return best
}
