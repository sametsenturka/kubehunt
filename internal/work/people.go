package work

import (
	"slices"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// Directory knows what each active person can see.
type Directory map[string]store.Access

// People reads the roles of everyone, together with the roles of their groups.
func People(tx *store.Tx) (Directory, error) {
	users, err := tx.Users()
	if err != nil {
		return nil, err
	}
	groups, err := tx.GroupBindings()
	if err != nil {
		return nil, err
	}
	return NewDirectory(users, groups), nil
}

// NewDirectory leaves out the people whose account is off.
func NewDirectory(users []store.User, groups []store.Binding) Directory {
	directory := Directory{}
	for _, user := range users {
		if user.Disabled {
			continue
		}
		principal := auth.Principal{Bindings: slices.Clone(user.Bindings)}
		for _, binding := range groups {
			if slices.Contains(user.Groups, binding.Group) {
				principal.Bindings = append(principal.Bindings, binding)
			}
		}
		directory[strings.ToLower(user.Username)] = principal.Access(auth.View)
	}
	return directory
}

// See reports whether a person can see a finding.
func (directory Directory) See(username string, finding store.Finding) bool {
	return directory.Allows(username, finding.Namespace, finding.Team)
}

// Allows reports whether a person can see an object.
func (directory Directory) Allows(username, namespace, team string) bool {
	access, known := directory[strings.ToLower(username)]
	return known && access.Allows(namespace, team)
}
