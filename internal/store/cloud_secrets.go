package store

import (
	"context"
	"database/sql"
)

// SealedCloudSecret is one envelope-encrypted credential value. Plaintext
// never touches SQLite; only the server crypto helper decrypts these fields.
type SealedCloudSecret struct {
	AccountID  int64  `json:"account_id"`
	FieldName  string `json:"field_name"`
	KeyVersion int    `json:"key_version"`
	WrapMode   string `json:"wrap_mode"` // kms or local
	WrappedDEK []byte `json:"-"`
	Nonce      []byte `json:"-"`
	Ciphertext []byte `json:"-"`
}

// SaveCloudSecret stores an encrypted credential and bumps the account's
// secret_version, returning the new version.
func (tx *Tx) SaveCloudSecret(secret SealedCloudSecret, expectedVersion int) (int, error) {
	account, err := tx.CloudAccount(secret.AccountID)
	if err != nil {
		return 0, err
	}
	if account.Version != expectedVersion {
		return 0, ErrConflict
	}
	err = tx.exec(`INSERT INTO cloud_secrets (account_id, field_name, key_version, wrap_mode, wrapped_dek, nonce, ciphertext, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(account_id, field_name) DO UPDATE SET key_version = excluded.key_version, wrap_mode = excluded.wrap_mode, wrapped_dek = excluded.wrapped_dek, nonce = excluded.nonce, ciphertext = excluded.ciphertext, updated_at = excluded.updated_at`,
		secret.AccountID, secret.FieldName, nonZeroVersion(secret.KeyVersion), secret.WrapMode, secret.WrappedDEK, secret.Nonce, secret.Ciphertext, millis(tx.Now), millis(tx.Now))
	if err != nil {
		return 0, err
	}
	return account.SecretVersion + 1, tx.exec(`UPDATE cloud_accounts SET secret_version = secret_version + 1, updated_at = ? WHERE id = ?`, millis(tx.Now), secret.AccountID)
}

func nonZeroVersion(v int) int {
	if v <= 0 {
		return 1
	}
	return v
}

// CloudSecret reads the sealed row for one credential field. Returns ErrNotFound
// when no stored secret exists for that field.
func (tx *Tx) CloudSecret(accountID int64, fieldName string) (SealedCloudSecret, error) {
	var item SealedCloudSecret
	err := tx.one(`SELECT account_id, field_name, key_version, wrap_mode, wrapped_dek, nonce, ciphertext FROM cloud_secrets WHERE account_id = ? AND field_name = ?`,
		[]any{accountID, fieldName}, &item.AccountID, &item.FieldName, &item.KeyVersion, &item.WrapMode, &item.WrappedDEK, &item.Nonce, &item.Ciphertext)
	return item, err
}

func (store *Store) CloudSecret(ctx context.Context, accountID int64, fieldName string) (SealedCloudSecret, error) {
	var item SealedCloudSecret
	err := store.one(ctx, `SELECT account_id, field_name, key_version, wrap_mode, wrapped_dek, nonce, ciphertext FROM cloud_secrets WHERE account_id = ? AND field_name = ?`,
		[]any{accountID, fieldName}, &item.AccountID, &item.FieldName, &item.KeyVersion, &item.WrapMode, &item.WrappedDEK, &item.Nonce, &item.Ciphertext)
	return item, err
}

// CloudSecretFields returns field names of stored secrets for one account.
func (store *Store) CloudSecretFields(ctx context.Context, accountID int64) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var fields []string
	err := store.query(ctx, func(rows *sql.Rows) error {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		fields = append(fields, name)
		return nil
	}, `SELECT field_name FROM cloud_secrets WHERE account_id = ? ORDER BY field_name`, accountID)
	return fields, err
}

func (tx *Tx) ClearCloudSecret(accountID int64, fieldName string, expectedVersion int) (int, error) {
	account, err := tx.CloudAccount(accountID)
	if err != nil {
		return 0, err
	}
	if account.Version != expectedVersion {
		return 0, ErrConflict
	}
	if err := tx.exec(`DELETE FROM cloud_secrets WHERE account_id = ? AND field_name = ?`, accountID, fieldName); err != nil {
		return 0, err
	}
	return account.SecretVersion + 1, tx.exec(`UPDATE cloud_accounts SET secret_version = secret_version + 1, updated_at = ? WHERE id = ?`, millis(tx.Now), accountID)
}
