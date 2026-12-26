package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// APIKey is a credential for scripts. The key itself is never stored.
type APIKey struct {
	ID        int64     `json:"id"`
	Hash      []byte    `json:"-"`
	Prefix    string    `json:"prefix"`
	Name      string    `json:"name"`
	UserID    int64     `json:"-"` // Zero is the local administrator.
	Owner     string    `json:"owner"`
	Scopes    []string  `json:"scopes"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	LastUsed  time.Time `json:"last_used,omitzero"`
	RevokedAt time.Time `json:"revoked_at,omitzero"`
}

const keyColumns = `k.id, k.hash, k.prefix, k.name, COALESCE(k.user_id, 0), COALESCE(u.username, 'local'), k.scopes, k.created_at, k.expires_at, k.last_used, k.revoked_at FROM api_keys k LEFT JOIN users u ON u.id = k.user_id`

func keyFields(key *APIKey) []any {
	return []any{&key.ID, &key.Hash, &key.Prefix, &key.Name, &key.UserID, &key.Owner, document{&key.Scopes}, instant{&key.CreatedAt}, instant{&key.ExpiresAt}, instant{&key.LastUsed}, instant{&key.RevokedAt}}
}

// APIKeys returns the keys of one user, or of everyone for a negative ID.
func (store *Store) APIKeys(ctx context.Context, user int64) ([]APIKey, error) {
	var keys []APIKey
	err := store.query(ctx, func(rows *sql.Rows) error {
		var key APIKey
		if err := rows.Scan(keyFields(&key)...); err != nil {
			return err
		}
		keys = append(keys, key)
		return nil
	}, `SELECT `+keyColumns+` WHERE ? < 0 OR COALESCE(k.user_id, 0) = ? ORDER BY k.revoked_at IS NOT NULL, k.id DESC`, user, user)
	return keys, err
}

// APIKeyByHash finds the key of a request.
func (store *Store) APIKeyByHash(ctx context.Context, hash []byte) (APIKey, error) {
	var key APIKey
	err := store.one(ctx, `SELECT `+keyColumns+` WHERE k.hash = ?`, []any{hash}, keyFields(&key)...)
	return key, err
}

func (tx *Tx) CreateAPIKey(key APIKey) (int64, error) {
	var user any
	if key.UserID != 0 {
		user = key.UserID
	}
	return tx.insert(`INSERT INTO api_keys (hash, prefix, name, user_id, scopes, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)`, key.Hash, key.Prefix, key.Name, user, list(key.Scopes), millis(tx.Now), millis(key.ExpiresAt))
}

// RevokeAPIKey ends a key. A negative user can revoke the key of anyone.
func (tx *Tx) RevokeAPIKey(id, user int64) error {
	changed, err := tx.changed(`UPDATE api_keys SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL AND (? < 0 OR COALESCE(user_id, 0) = ?)`, millis(tx.Now), id, user, user)
	if err == nil && changed == 0 {
		return ErrNotFound
	}
	return err
}

// TouchAPIKey records that a key was used.
func (store *Store) TouchAPIKey(ctx context.Context, id int64) error {
	return store.Write(ctx, func(tx *Tx) error {
		return tx.exec(`UPDATE api_keys SET last_used = ? WHERE id = ?`, millis(tx.Now), id)
	})
}

// Response is a stored answer to a write request with an idempotency key.
type Response struct {
	Fingerprint []byte
	Status      int
	ContentType string
	Body        []byte
}

const idempotencyLifetime = 24 * time.Hour

// StoredResponse returns the earlier answer to the same idempotency key.
func (store *Store) StoredResponse(ctx context.Context, key int64, name string) (*Response, error) {
	var response Response
	err := store.one(ctx, `SELECT fingerprint, status, content_type, body FROM idempotency_keys WHERE api_key_id = ? AND key = ? AND created_at > ?`, []any{key, name, millis(store.Now().Add(-idempotencyLifetime))}, &response.Fingerprint, &response.Status, &response.ContentType, &response.Body)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	return &response, err
}

func (store *Store) StoreResponse(ctx context.Context, key int64, name string, response Response) error {
	return store.Write(ctx, func(tx *Tx) error {
		return tx.exec(`INSERT OR REPLACE INTO idempotency_keys (api_key_id, key, fingerprint, status, content_type, body, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`, key, name, response.Fingerprint, response.Status, response.ContentType, response.Body, millis(tx.Now))
	})
}
