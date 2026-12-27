// Package notify sends messages to people and to other systems. It keeps a
// queue in the database, so a message survives a restart.
package notify

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	// SecretPrefix starts the name of every environment variable that a channel
	// can read. Without it, a channel could send any variable away.
	SecretPrefix = "KUBEHUNT_"
	// DefaultSecrets is the directory of the files that a channel can read.
	DefaultSecrets = "/etc/kubehunt/secrets"

	maxSecret = 8192
)

var errSecret = errors.New("write env:" + SecretPrefix + "NAME or file:/path, and not the secret itself")

// Secrets reads what channels refer to.
type Secrets struct {
	// Directory holds the files. A channel cannot read a file outside it.
	Directory string
}

// name checks a reference without reading it. It returns the environment
// variable, or the path below the directory.
func (secrets Secrets) name(reference string) (kind, name string, err error) {
	kind, name, _ = strings.Cut(reference, ":")
	switch kind {
	case "env":
		if !strings.HasPrefix(name, SecretPrefix) || name == SecretPrefix {
			return "", "", fmt.Errorf("the name of an environment variable must start with %s", SecretPrefix)
		}
		return kind, name, nil
	case "file":
		path, err := filepath.Rel(secrets.Directory, name)
		if err != nil || !filepath.IsLocal(path) || path == "." {
			return "", "", fmt.Errorf("a secret file must be in %s", secrets.Directory)
		}
		return kind, path, nil
	}
	return "", "", errSecret
}

// Check explains what is wrong with a reference, without reading it.
func (secrets Secrets) Check(reference string) error {
	_, _, err := secrets.name(reference)
	return err
}

// Read returns a secret. Its errors never contain the value.
func (secrets Secrets) Read(reference string) (string, error) {
	kind, name, err := secrets.name(reference)
	if err != nil {
		return "", err
	}
	value := os.Getenv(name)
	if kind == "file" {
		root, err := os.OpenRoot(secrets.Directory)
		if err != nil {
			return "", err
		}
		defer root.Close()
		file, err := root.Open(name)
		if err != nil {
			return "", err
		}
		defer file.Close()
		data, err := io.ReadAll(io.LimitReader(file, maxSecret))
		if err != nil {
			return "", err
		}
		value = strings.TrimSpace(string(data))
	}
	if value == "" {
		return "", fmt.Errorf("%s is empty", reference)
	}
	return value, nil
}
