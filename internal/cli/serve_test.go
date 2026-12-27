package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sametsenturka/kubehunt/internal/store"
	"github.com/sametsenturka/kubehunt/internal/web"
)

func serve(t *testing.T, arguments ...string) (web.Options, error) {
	t.Helper()
	server := &recordingWebServer{}
	command := newRootCommandWithWeb(&recordingScanner{}, server, &bytes.Buffer{})
	command.SetArgs(append([]string{"serve"}, arguments...))
	err := command.Execute()
	if err != nil && server.called {
		t.Fatal("the server started in spite of an error")
	}
	return server.options, err
}

func TestServeScansSeveralContexts(t *testing.T) {
	options, err := serve(t, "--context", "a", "--context", "b", "--code", ".", "--schedule", "6h", "--ephemeral")
	if err != nil {
		t.Fatal(err)
	}
	if len(options.Clusters) != 2 || options.Clusters[1].Name != "b" || options.Clusters[1].Scan.Context != "b" || options.Clusters[1].Scan.CodePath != "" || options.Clusters[0].Scan.CodePath != "." {
		t.Fatalf("clusters = %+v", options.Clusters)
	}
	if options.Data != "" || options.Schedule != "6h" {
		t.Fatalf("options = %+v", options)
	}
}

func TestServeReadsClustersFromAFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "clusters.yaml")
	write := func(text string) {
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("clusters:\n- name: production\n  context: prod\n  namespaces: [shop]\n  schedule: 0 2 * * *\n  timezone: Europe/Istanbul\n  images: true\n- context: staging\n  allowPartial: false\n")
	options, err := serve(t, "--config", file, "--allow-partial", "--data", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	first, second := options.Clusters[0], options.Clusters[1]
	if first.Name != "production" || first.Scan.Context != "prod" || first.Timezone != "Europe/Istanbul" || !first.Scan.Images.Enabled || !first.Scan.AllowPartial || first.Scan.Namespaces[0] != "shop" {
		t.Errorf("first = %+v", first)
	}
	if second.Name != "staging" || second.Scan.AllowPartial || second.Scan.Images.Enabled {
		t.Errorf("second = %+v", second)
	}
	if _, err := serve(t, "--config", file, "--context", "x"); err == nil {
		t.Error("a context next to a file was accepted")
	}
	for _, text := range []string{"", "clusters: []", "clusters:\n- shedule: 6h\n  context: a", "clusters:\n- images: true"} {
		write(text)
		if _, err := serve(t, "--config", file); err == nil {
			t.Errorf("%q was accepted", text)
		}
	}
}

func TestServeReadsTheClientSecretFromItsStore(t *testing.T) {
	t.Setenv("KUBEHUNT_TEST_SECRET", "s3cret")
	base := []string{"--auth", "--data", t.TempDir(), "--oidc-issuer", "https://id.example.com", "--oidc-client-id", "kubehunt", "--external-url", "https://kubehunt.example.com"}
	options, err := serve(t, append(base, "--oidc-client-secret", "env:KUBEHUNT_TEST_SECRET", "--oidc-group-role", "security=admin")...)
	if err != nil {
		t.Fatal(err)
	}
	if options.OIDC.ClientSecret != "s3cret" || options.OIDCGroups["security"] != store.RoleAdmin {
		t.Errorf("options = %+v", options)
	}
	for _, extra := range [][]string{{"--oidc-client-secret", "s3cret"}, {"--oidc-client-secret", "env:KUBEHUNT_MISSING"}, {"--oidc-group-role", "security=root"}} {
		if _, err := serve(t, append(base, extra...)...); err == nil {
			t.Errorf("%v was accepted", extra)
		} else if strings.Contains(err.Error(), "s3cret") {
			t.Errorf("the error repeats the secret: %v", err)
		}
	}
	if _, err := serve(t, "--oidc-issuer", "https://id.example.com"); err == nil {
		t.Error("single sign-on without accounts was accepted")
	}
}

func TestFirstAdministratorAndAuditCheck(t *testing.T) {
	directory := t.TempDir()
	run := func(input string, arguments ...string) (string, error) {
		var output bytes.Buffer
		command := newRootCommand(&recordingScanner{}, &output)
		command.SetIn(strings.NewReader(input))
		command.SetArgs(append(arguments, "--data", directory))
		err := command.Execute()
		return output.String(), err
	}
	if _, err := run("short\n", "user", "create", "ada", "--role", "admin", "--password-stdin"); err == nil {
		t.Error("a short password was accepted")
	}
	if _, err := run("", "user", "create", "ada", "--role", "admin"); err == nil {
		t.Error("a password was not required")
	}
	if output, err := run("correct horse battery\n", "user", "create", "ada", "--role", "admin", "--password-stdin"); err != nil || strings.Contains(output, "horse") {
		t.Fatalf("%q %v", output, err)
	}
	if output, err := run("", "audit", "verify"); err != nil || !strings.Contains(output, "1 audit record is intact") {
		t.Errorf("%q %v", output, err)
	}
	database, err := store.Open(context.Background(), directory)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	user, err := database.UserByName(context.Background(), "ada")
	if err != nil || user.Bindings[0].Role != store.RoleAdmin {
		t.Errorf("%+v %v", user, err)
	}
	directory = filepath.Join(directory, "missing")
	if _, err := run("", "audit", "verify"); err == nil {
		t.Error("a missing database counts as intact")
	}
}
