package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Role names a fixed set of permissions.
type Role string

const (
	RoleViewer  Role = "viewer"
	RoleAnalyst Role = "analyst"
	RoleAdmin   Role = "admin"
)

// Roles lists the roles from the least to the most powerful.
var Roles = []Role{RoleViewer, RoleAnalyst, RoleAdmin}

// ErrLastAdmin protects the console from being locked for everyone.
var ErrLastAdmin = errors.New("this is the last active administrator, so give another person the admin role first")

// Binding gives a role to a person or to a group from the identity provider.
// Empty lists mean every namespace and team.
type Binding struct {
	ID         int64    `json:"-"`
	Group      string   `json:"group,omitempty"`
	Role       Role     `json:"role"`
	Namespaces []string `json:"namespaces,omitempty"`
	Teams      []string `json:"teams,omitempty"`
}

// Scoped reports whether the binding covers only a part of the data.
func (binding Binding) Scoped() bool { return len(binding.Namespaces) > 0 || len(binding.Teams) > 0 }

// User is a person who can sign in.
type User struct {
	ID           int64
	Username     string
	DisplayName  string
	PasswordHash string
	Issuer       string
	Subject      string
	// Groups come from the identity provider at the last sign-in.
	Groups    []string
	Disabled  bool
	CreatedAt time.Time
	LastLogin time.Time
	Version   int
	Bindings  []Binding
	Teams     []string
	Sessions  int
}

// Label is the name to show for a person.
func (user User) Label() string {
	if user.DisplayName != "" {
		return user.DisplayName
	}
	return user.Username
}

const userColumns = `id, username, display_name, password_hash, issuer, subject, groups, disabled, created_at, last_login, version, (SELECT COUNT(*) FROM sessions WHERE user_id = users.id)`

// reader runs a query inside or outside a transaction.
type reader func(scan func(*sql.Rows) error, statement string, arguments ...any) error

func (store *Store) reader(ctx context.Context) reader {
	return func(scan func(*sql.Rows) error, statement string, arguments ...any) error {
		return store.query(ctx, scan, statement, arguments...)
	}
}

func (store *Store) users(ctx context.Context, where string, arguments ...any) ([]User, error) {
	return users(store.reader(ctx), where, arguments...)
}

// Users returns everyone who can sign in.
func (tx *Tx) Users() ([]User, error) { return users(tx.query, "") }

func users(query reader, where string, arguments ...any) ([]User, error) {
	var users []User
	err := query(func(rows *sql.Rows) error {
		var user User
		if err := rows.Scan(&user.ID, &user.Username, &user.DisplayName, &user.PasswordHash, &user.Issuer, &user.Subject, document{&user.Groups}, &user.Disabled, instant{&user.CreatedAt}, instant{&user.LastLogin}, &user.Version, &user.Sessions); err != nil {
			return err
		}
		users = append(users, user)
		return nil
	}, `SELECT `+userColumns+` FROM users`+where+` ORDER BY username`, arguments...)
	if err != nil {
		return nil, err
	}
	positions := make(map[int64]int, len(users))
	for index, user := range users {
		positions[user.ID] = index
	}
	if err := query(func(rows *sql.Rows) error {
		var binding Binding
		var id int64
		if err := rows.Scan(&binding.ID, &id, &binding.Role, document{&binding.Namespaces}, document{&binding.Teams}); err != nil {
			return err
		}
		if index, wanted := positions[id]; wanted {
			users[index].Bindings = append(users[index].Bindings, binding)
		}
		return nil
	}, `SELECT id, user_id, role, namespaces, teams FROM role_bindings WHERE user_id IS NOT NULL ORDER BY id`); err != nil {
		return nil, err
	}
	err = query(func(rows *sql.Rows) error {
		var id int64
		var team string
		if err := rows.Scan(&id, &team); err != nil {
			return err
		}
		if index, wanted := positions[id]; wanted {
			users[index].Teams = append(users[index].Teams, team)
		}
		return nil
	}, `SELECT m.user_id, t.name FROM team_members m JOIN teams t ON t.id = m.team_id ORDER BY t.name`)
	return users, err
}

// Users returns everyone by name.
func (store *Store) Users(ctx context.Context) ([]User, error) { return store.users(ctx, "") }

func (store *Store) oneUser(ctx context.Context, where string, arguments ...any) (User, error) {
	users, err := store.users(ctx, where, arguments...)
	if err != nil {
		return User{}, err
	}
	if len(users) != 1 {
		return User{}, ErrNotFound
	}
	return users[0], nil
}

func (store *Store) User(ctx context.Context, id int64) (User, error) {
	return store.oneUser(ctx, ` WHERE id = ?`, id)
}

func (store *Store) UserByName(ctx context.Context, username string) (User, error) {
	return store.oneUser(ctx, ` WHERE username = ?`, username)
}

// UserByIdentity finds a person from the identity provider.
func (store *Store) UserByIdentity(ctx context.Context, issuer, subject string) (User, error) {
	return store.oneUser(ctx, ` WHERE issuer = ? AND subject = ?`, issuer, subject)
}

// CreateUser adds a person with their roles.
func (tx *Tx) CreateUser(user User) (int64, error) {
	var taken int
	if err := tx.one(`SELECT COUNT(*) FROM users WHERE username = ?`, []any{user.Username}, &taken); err != nil {
		return 0, err
	}
	if taken > 0 {
		return 0, fmt.Errorf("the user name %q is already in use", user.Username)
	}
	id, err := tx.insert(`INSERT INTO users (username, display_name, password_hash, issuer, subject, groups, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`, user.Username, user.DisplayName, user.PasswordHash, user.Issuer, user.Subject, list(user.Groups), millis(tx.Now))
	if err != nil {
		return 0, err
	}
	return id, tx.bind(id, user.Bindings)
}

func (tx *Tx) bind(user int64, bindings []Binding) error {
	for _, binding := range bindings {
		if err := tx.exec(`INSERT INTO role_bindings (user_id, role, namespaces, teams) VALUES (?, ?, ?, ?)`, user, string(binding.Role), list(binding.Namespaces), list(binding.Teams)); err != nil {
			return err
		}
	}
	return nil
}

// hasAdmin reports whether an enabled person can still administer everything.
func (tx *Tx) hasAdmin() error {
	var count int
	if err := tx.one(`SELECT COUNT(*) FROM users u JOIN role_bindings b ON b.user_id = u.id WHERE u.disabled = 0 AND b.role = 'admin' AND b.namespaces = '[]' AND b.teams = '[]'`, nil, &count); err != nil {
		return err
	}
	if count == 0 {
		return ErrLastAdmin
	}
	return nil
}

// UpdateUser changes roles and the disabled state, and ends every session of
// the person, so that the change applies at once.
func (tx *Tx) UpdateUser(id int64, version int, disabled bool, bindings []Binding) error {
	changed, err := tx.changed(`UPDATE users SET disabled = ?, version = version + 1 WHERE id = ? AND version = ?`, disabled, id, version)
	if err != nil {
		return err
	}
	if changed == 0 {
		return ErrConflict
	}
	if err := tx.exec(`DELETE FROM role_bindings WHERE user_id = ?`, id); err != nil {
		return err
	}
	if err := tx.bind(id, bindings); err != nil {
		return err
	}
	if err := tx.hasAdmin(); err != nil {
		return err
	}
	return tx.EndSessions(id)
}

// SetPassword replaces the password hash and ends every session of the person.
func (tx *Tx) SetPassword(id int64, hash string) error {
	if err := tx.exec(`UPDATE users SET password_hash = ?, version = version + 1 WHERE id = ?`, hash, id); err != nil {
		return err
	}
	return tx.EndSessions(id)
}

// UpgradePassword stores the same password with stronger parameters.
func (tx *Tx) UpgradePassword(id int64, hash string) error {
	return tx.exec(`UPDATE users SET password_hash = ? WHERE id = ?`, hash, id)
}

// DeleteUser removes a person. The audit records keep the name.
func (tx *Tx) DeleteUser(id int64) error {
	var username string
	if err := tx.one(`SELECT username FROM users WHERE id = ?`, []any{id}, &username); err != nil {
		return err
	}
	if err := tx.unassign(username); err != nil {
		return err
	}
	if err := tx.exec(`DELETE FROM users WHERE id = ?`, id); err != nil {
		return err
	}
	return tx.hasAdmin()
}

// GroupBindings returns the roles of identity provider groups.
func (store *Store) GroupBindings(ctx context.Context) ([]Binding, error) {
	return groupBindings(store.reader(ctx))
}

func (tx *Tx) GroupBindings() ([]Binding, error) { return groupBindings(tx.query) }

func groupBindings(query reader) ([]Binding, error) {
	var bindings []Binding
	err := query(func(rows *sql.Rows) error {
		var binding Binding
		if err := rows.Scan(&binding.ID, &binding.Group, &binding.Role, document{&binding.Namespaces}, document{&binding.Teams}); err != nil {
			return err
		}
		bindings = append(bindings, binding)
		return nil
	}, `SELECT id, group_name, role, namespaces, teams FROM role_bindings WHERE user_id IS NULL ORDER BY group_name, id`)
	return bindings, err
}

func (tx *Tx) AddGroupBinding(binding Binding) (int64, error) {
	return tx.insert(`INSERT INTO role_bindings (group_name, role, namespaces, teams) VALUES (?, ?, ?, ?)`, binding.Group, string(binding.Role), list(binding.Namespaces), list(binding.Teams))
}

// DeleteGroupBinding also ends the sessions of the people in the group.
func (tx *Tx) DeleteGroupBinding(id int64) error {
	var group string
	if err := tx.one(`SELECT group_name FROM role_bindings WHERE id = ? AND user_id IS NULL`, []any{id}, &group); err != nil {
		return err
	}
	if err := tx.exec(`DELETE FROM role_bindings WHERE id = ?`, id); err != nil {
		return err
	}
	return tx.exec(`DELETE FROM sessions WHERE user_id IN (SELECT u.id FROM users u, json_each(u.groups) g WHERE g.value = ?)`, group)
}

// SetGroups stores the groups that the identity provider reports for a person.
func (tx *Tx) SetGroups(user int64, groups []string) error {
	return tx.exec(`UPDATE users SET groups = ? WHERE id = ?`, list(groups), user)
}

// Session is one sign-in on one device.
type Session struct {
	Hash      []byte
	UserID    int64
	CSRF      string
	CreatedAt time.Time
	LastSeen  time.Time
	Address   string
	Agent     string
}

func (tx *Tx) CreateSession(session Session) error {
	if err := tx.exec(`INSERT INTO sessions (hash, user_id, csrf, created_at, last_seen, address, agent) VALUES (?, ?, ?, ?, ?, ?, ?)`, session.Hash, session.UserID, session.CSRF, millis(tx.Now), millis(tx.Now), session.Address, session.Agent); err != nil {
		return err
	}
	return tx.exec(`UPDATE users SET last_login = ? WHERE id = ?`, millis(tx.Now), session.UserID)
}

// Session returns a session by the hash of its token.
func (store *Store) Session(ctx context.Context, hash []byte) (Session, error) {
	session := Session{Hash: hash}
	err := store.one(ctx, `SELECT user_id, csrf, created_at, last_seen, address, agent FROM sessions WHERE hash = ?`, []any{hash}, &session.UserID, &session.CSRF, instant{&session.CreatedAt}, instant{&session.LastSeen}, &session.Address, &session.Agent)
	return session, err
}

// TouchSession records activity, which moves the idle limit.
func (store *Store) TouchSession(ctx context.Context, hash []byte) error {
	return store.Write(ctx, func(tx *Tx) error {
		return tx.exec(`UPDATE sessions SET last_seen = ? WHERE hash = ?`, millis(tx.Now), hash)
	})
}

func (tx *Tx) EndSession(hash []byte) error {
	return tx.exec(`DELETE FROM sessions WHERE hash = ?`, hash)
}

// EndSessions signs a person out everywhere.
func (tx *Tx) EndSessions(user int64) error {
	return tx.exec(`DELETE FROM sessions WHERE user_id = ?`, user)
}

// Team groups people. Its name matches the owner label in the cluster.
type Team struct {
	ID      int64    `json:"id"`
	Name    string   `json:"name"`
	Members []string `json:"members"`
}

func (store *Store) Teams(ctx context.Context) ([]Team, error) {
	var teams []Team
	err := store.query(ctx, func(rows *sql.Rows) error {
		var id int64
		var name, member string
		if err := rows.Scan(&id, &name, &member); err != nil {
			return err
		}
		if len(teams) == 0 || teams[len(teams)-1].ID != id {
			teams = append(teams, Team{ID: id, Name: name, Members: []string{}})
		}
		if member != "" {
			last := &teams[len(teams)-1]
			last.Members = append(last.Members, member)
		}
		return nil
	}, `SELECT t.id, t.name, COALESCE(u.username, '') FROM teams t LEFT JOIN team_members m ON m.team_id = t.id LEFT JOIN users u ON u.id = m.user_id ORDER BY t.name, t.id, u.username`)
	return teams, err
}

// SaveTeam creates a team or replaces its members.
func (tx *Tx) SaveTeam(name string, members []string) (int64, error) {
	if err := tx.exec(`INSERT INTO teams (name) VALUES (?) ON CONFLICT(name) DO NOTHING`, name); err != nil {
		return 0, err
	}
	var id int64
	if err := tx.one(`SELECT id FROM teams WHERE name = ?`, []any{name}, &id); err != nil {
		return 0, err
	}
	if err := tx.exec(`DELETE FROM team_members WHERE team_id = ?`, id); err != nil {
		return 0, err
	}
	for _, member := range members {
		added, err := tx.changed(`INSERT OR IGNORE INTO team_members (team_id, user_id) SELECT ?, id FROM users WHERE username = ?`, id, member)
		if err != nil {
			return 0, err
		}
		if added == 0 {
			return 0, fmt.Errorf("there is no user named %q", member)
		}
	}
	return id, nil
}

func (tx *Tx) DeleteTeam(id int64) (string, error) {
	var name string
	if err := tx.one(`SELECT name FROM teams WHERE id = ?`, []any{id}, &name); err != nil {
		return "", err
	}
	return name, tx.exec(`DELETE FROM teams WHERE id = ?`, id)
}
