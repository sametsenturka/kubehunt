package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"go.yaml.in/yaml/v3"
	"golang.org/x/term"

	"github.com/sametsenturka/kubehunt/internal/app"
	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/notify"
	"github.com/sametsenturka/kubehunt/internal/store"
	"github.com/sametsenturka/kubehunt/internal/web"
)

// maxSecretBytes is far more than a client secret or a password needs.
const maxSecretBytes = 64 << 10

// serveFlags holds the flags of the serve command as a person writes them.
type serveFlags struct {
	web.Options
	contexts        []string
	auditLogs       []string
	config          string
	ephemeral       bool
	secret          string
	cloudSecretsDir string
	secretsKey      string
	secretsKmsKey   string
	groupRoles      map[string]string
}

func newServeCommand(server WebServer) *cobra.Command {
	var flags serveFlags
	command := &cobra.Command{
		Use:   "serve",
		Short: "Scan clusters on a schedule and show the results in a web console",
		Args:  cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			if server == nil {
				return errors.New("serve: web server is not configured")
			}
			options, err := flags.options(command)
			if err != nil {
				return fmt.Errorf("serve: %w", err)
			}
			return server.Run(command.Context(), options)
		},
	}
	set := command.Flags()
	bindScanFlags(command, &flags.Scan, false)
	set.StringSliceVar(&flags.contexts, "context", nil, "kubeconfig context to scan (repeat for more clusters, defaults to the current context)")
	set.StringVar(&flags.config, "config", "", "YAML file that lists the clusters with their own settings")
	set.StringVar(&flags.Listen, "listen", web.DefaultListenAddress, "address of the console")
	set.StringVar(&flags.Schedule, "schedule", "", `repeat the scans, as an interval such as "6h" or a cron expression such as "0 2 * * *"`)
	set.StringVar(&flags.Timezone, "timezone", "UTC", "time zone of the schedule and of the dates in the console, such as Europe/Istanbul")
	bindData(command, &flags.Data)
	set.BoolVar(&flags.ephemeral, "ephemeral", false, "keep the history in memory, and forget it when the console stops")
	set.BoolVar(&flags.SignIn, "auth", false, "ask people to sign in")
	set.StringVar(&flags.Certificate, "tls-cert", "", "certificate file for HTTPS")
	set.StringVar(&flags.Key, "tls-key", "", "private key file for HTTPS")
	set.StringVar(&flags.ExternalURL, "external-url", "", "address that people open, such as https://kubehunt.example.com")
	set.StringSliceVar(&flags.NotifyInternal, "notify-internal", nil, "host name, address, or network inside your own network that notifications may use (repeat for more)")
	set.StringVar(&flags.Chromium, "chromium", "", "Chromium or Chrome browser that turns scheduled reports into PDF files (without it, they are HTML files)")
	set.StringVar(&flags.NotifySecrets, "notify-secrets", notify.DefaultSecrets, "directory of the secret files that channels and connections can name")
	set.StringArrayVar(&flags.auditLogs, "audit-log", nil, "audit log file of the API server on this computer, as a path, or as CONTEXT=PATH with more than one --context (repeat for more)")
	set.StringVar(&flags.ExportDir, "export-dir", "", "directory in which connections may write findings as JSON lines (none by default)")
	set.StringVar(&flags.cloudSecretsDir, "cloud-secrets-dir", "", "directory inside which file: cloud credential references are read (defaults to <data>/secrets)")
	set.StringVar(&flags.secretsKey, "secrets-key", "", "AES-256 master key for stored cloud secrets as env:NAME or file:/path (0600 file permissions)")
	set.StringVar(&flags.secretsKmsKey, "secrets-kms-key", "", "AWS KMS key ARN for envelope encryption of stored cloud secrets")
	set.StringVar(&flags.OIDC.Issuer, "oidc-issuer", "", "issuer URL of an OpenID Connect provider for single sign-on")
	set.StringVar(&flags.OIDC.ClientID, "oidc-client-id", "", "client ID at the provider")
	set.StringVar(&flags.secret, "oidc-client-secret", "", "where to read the client secret: env:NAME or file:/path")
	set.StringVar(&flags.OIDC.GroupsClaim, "oidc-groups-claim", "groups", "claim that holds the groups of a person")
	set.StringVar(&flags.OIDC.Name, "oidc-name", "single sign-on", "name of the provider on the sign-in page")
	set.StringToStringVar(&flags.groupRoles, "oidc-group-role", nil, "role of a provider group, such as security=admin (repeat for more groups)")
	set.BoolVar(&flags.DisablePasswordSignIns, "no-password-sign-in", false, "accept only single sign-on")
	return command
}

func bindData(command *cobra.Command, target *string) {
	command.Flags().StringVar(target, "data", "", "directory of the scan history and accounts (defaults to the user configuration directory)")
}

// dataDirectory returns the directory of the database.
func dataDirectory(chosen string) (string, error) {
	if chosen != "" {
		return chosen, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("find the user configuration directory, or name one with --data: %w", err)
	}
	return filepath.Join(base, "kubehunt"), nil
}

func (flags *serveFlags) options(command *cobra.Command) (web.Options, error) {
	options := flags.Options
	if flags.ephemeral {
		if options.Data != "" {
			return options, errors.New("choose either --data or --ephemeral")
		}
		if options.SignIn {
			return options, errors.New("accounts need stored data, so --auth does not work with --ephemeral")
		}
	} else {
		var err error
		if options.Data, err = dataDirectory(options.Data); err != nil {
			return options, err
		}
	}
	if !options.SignIn && (options.OIDC.Issuer != "" || len(flags.groupRoles) > 0 || options.DisablePasswordSignIns) {
		return options, errors.New("single sign-on needs --auth")
	}
	if options.OIDC.Issuer != "" {
		if options.OIDC.ClientID == "" {
			return options, errors.New("single sign-on needs --oidc-client-id")
		}
		if flags.secret != "" {
			secret, err := readSecret(flags.secret)
			if err != nil {
				return options, fmt.Errorf("--oidc-client-secret: %w", err)
			}
			options.OIDC.ClientSecret = secret
		}
	}
	options.OIDCGroups = map[string]store.Role{}
	for group, name := range flags.groupRoles {
		role, err := auth.ParseRole(name)
		if err != nil {
			return options, fmt.Errorf("--oidc-group-role %s: %w", group, err)
		}
		options.OIDCGroups[group] = role
	}

	options.CloudSecretsDir = flags.cloudSecretsDir
	options.SecretsKey = flags.secretsKey
	if flags.secretsKey != "" && flags.secretsKmsKey != "" {
		return options, errors.New("choose either --secrets-key or --secrets-kms-key, not both")
	}
	if flags.secretsKmsKey != "" {
		wrapper, err := newAWSKMSWrapper(command.Context(), flags.secretsKmsKey)
		if err != nil {
			return options, fmt.Errorf("--secrets-kms-key: %w", err)
		}
		options.CloudKMS = wrapper
	}
	planes, collectors, tokens, err := newAWSCloudRuntime(command.Context())
	if err != nil {
		return options, fmt.Errorf("initialize AWS cloud scanner: %w", err)
	}
	options.CloudControlPlanes, options.CloudCollectors, options.CloudTokens = planes, collectors, tokens

	if flags.config != "" {
		for _, name := range []string{"context", "namespace", "code", "images", "audit-log"} {
			if command.Flags().Changed(name) {
				return options, fmt.Errorf("--%s belongs into the file of --config", name)
			}
		}
		data, err := os.ReadFile(flags.config)
		if err != nil {
			return options, err
		}
		if options.Clusters, err = parseClusters(data, options.Scan); err != nil {
			return options, fmt.Errorf("%s: %w", flags.config, err)
		}
		if options.CloudAccountsYAML, err = parseCloudAccountsYAML(data); err != nil {
			return options, fmt.Errorf("%s cloudAccounts: %w", flags.config, err)
		}
		return options, nil
	}
	switch len(flags.contexts) {
	case 0:
	case 1:
		options.Scan.Context = flags.contexts[0]
	default:
		for index, name := range flags.contexts {
			scan := options.Scan
			scan.Context = name
			if index > 0 {
				// The source code belongs to no cluster, so one scan is enough.
				scan.CodePath = ""
			}
			options.Clusters = append(options.Clusters, web.Cluster{Name: name, Scan: scan})
		}
	}
	return options, flags.addAuditLogs(&options)
}

// addAuditLogs gives each log file to its cluster.
func (flags *serveFlags) addAuditLogs(options *web.Options) error {
	for _, text := range flags.auditLogs {
		if len(options.Clusters) == 0 {
			if options.AuditLog != "" {
				return errors.New("--audit-log: one cluster has one log file")
			}
			options.AuditLog = strings.TrimPrefix(text, options.Scan.Context+"=")
			continue
		}
		name, path, found := strings.Cut(text, "=")
		index := slices.IndexFunc(options.Clusters, func(cluster web.Cluster) bool { return cluster.Name == name })
		if !found || path == "" || index < 0 {
			return fmt.Errorf("--audit-log %q: with more than one cluster, write CONTEXT=PATH with a name from --context", text)
		}
		if options.Clusters[index].AuditLog != "" {
			return fmt.Errorf("--audit-log: %s has two log files", name)
		}
		options.Clusters[index].AuditLog = path
	}
	return nil
}

// clusterEntry is one cluster in the file of --config.
type clusterEntry struct {
	Name                string   `yaml:"name"`
	Kubeconfig          string   `yaml:"kubeconfig"`
	Context             string   `yaml:"context"`
	Namespaces          []string `yaml:"namespaces"`
	Schedule            string   `yaml:"schedule"`
	Timezone            string   `yaml:"timezone"`
	Images              bool     `yaml:"images"`
	Code                string   `yaml:"code"`
	AllowPartial        *bool    `yaml:"allowPartial"`
	AllowExecCredential *bool    `yaml:"allowExecCredential"`
	AuditLog            string   `yaml:"auditLog"`
	CloudAccount        string   `yaml:"cloudAccount"`
	CloudCluster        string   `yaml:"cloudCluster"`
	CloudNativeID       string   `yaml:"cloudNativeID"`
}

// cloudAccountEntry is one inbound cloud account in --config YAML. Secrets use
// env:/file: references; roleArn and regions are non-secret settings.
type cloudAccountEntry struct {
	Name            string            `yaml:"name"`
	Provider        string            `yaml:"provider"`
	AccountID       string            `yaml:"accountId"`
	TenantID        string            `yaml:"tenantId"`
	ClientID        string            `yaml:"clientId"`
	RoleArn         string            `yaml:"roleArn"`
	ExternalID      string            `yaml:"externalId"`
	AccessKeyID     string            `yaml:"accessKeyId"`
	SecretAccessKey string            `yaml:"secretAccessKey"`
	ClientSecret    string            `yaml:"clientSecret"`
	ProjectID       string            `yaml:"projectId"`
	SubscriptionID  string            `yaml:"subscriptionId"`
	Regions         []string          `yaml:"regions"`
	Parameters      map[string]string `yaml:"parameters"`
}

func (a cloudAccountEntry) storeModel() (store.CloudAccount, error) {
	if a.Name == "" || (a.Provider != "aws" && a.Provider != "gcp" && a.Provider != "azure") {
		return store.CloudAccount{}, fmt.Errorf("cloud account %q needs a name and provider aws, gcp, or azure", a.Name)
	}
	if a.SecretAccessKey != "" && !strings.HasPrefix(a.SecretAccessKey, "env:") && !strings.HasPrefix(a.SecretAccessKey, "file:") {
		return store.CloudAccount{}, fmt.Errorf("cloudAccounts.%s.secretAccessKey must be an env: or file: reference", a.Name)
	}
	scopeID := a.AccountID
	if scopeID == "" {
		if a.ProjectID != "" {
			scopeID = a.ProjectID
		} else {
			scopeID = a.SubscriptionID
		}
	}
	authMethod := "default-chain"
	if a.RoleArn != "" {
		authMethod = "role-assume"
	}
	cfgMap := map[string]any{"roleArn": a.RoleArn}
	cfgData, _ := json.Marshal(cfgMap)
	regions := a.Regions
	if regions == nil {
		regions = []string{}
	}
	return store.CloudAccount{
		Name: a.Name, Provider: a.Provider, ManagedBy: "yaml", AuthMethod: authMethod,
		ScopeID: scopeID, TenantID: a.TenantID, Regions: regions,
		Config: cfgData, Enabled: true, CreatedBy: "config",
	}, nil
}

func parseCloudAccountsYAML(data []byte) ([]store.CloudAccount, error) {
	var file struct {
		Clusters      []clusterEntry      `yaml:"clusters"`
		CloudAccounts []cloudAccountEntry `yaml:"cloudAccounts"`
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&file); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	out := make([]store.CloudAccount, 0, len(file.CloudAccounts))
	seen := map[string]bool{}
	for _, entry := range file.CloudAccounts {
		if seen[entry.Name] {
			return nil, fmt.Errorf("duplicate cloud account name %q", entry.Name)
		}
		seen[entry.Name] = true
		model, err := entry.storeModel()
		if err != nil {
			return nil, err
		}
		out = append(out, model)
	}
	return out, nil
}

func parseClusters(data []byte, defaults app.ScanOptions) ([]web.Cluster, error) {
	var file struct {
		Clusters      []clusterEntry      `yaml:"clusters"`
		CloudAccounts []cloudAccountEntry `yaml:"cloudAccounts"`
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&file); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(file.Clusters) == 0 {
		return nil, errors.New(`the file needs a list named "clusters"`)
	}
	accountsByName := map[string]cloudAccountEntry{}
	for _, account := range file.CloudAccounts {
		accountsByName[account.Name] = account
	}
	var clusters []web.Cluster
	for index, entry := range file.Clusters {
		scan := defaults
		scan.Context, scan.Namespaces, scan.CodePath, scan.Images.Enabled = entry.Context, entry.Namespaces, entry.Code, entry.Images
		if entry.Kubeconfig != "" {
			scan.Kubeconfig = entry.Kubeconfig
		}
		if entry.AllowPartial != nil {
			scan.AllowPartial = *entry.AllowPartial
		}
		if entry.AllowExecCredential != nil {
			scan.AllowExecCredential = *entry.AllowExecCredential
		}
		name := entry.Name
		if name == "" {
			name = entry.Context
		}
		if entry.CloudAccount != "" {
			if entry.Kubeconfig != "" || entry.Context != "" {
				return nil, fmt.Errorf("cluster %d: cloudAccount and kubeconfig/context are mutually exclusive", index+1)
			}
			acct, ok := accountsByName[entry.CloudAccount]
			if !ok {
				return nil, fmt.Errorf("cluster %d: cloudAccount %q is not defined in cloudAccounts", index+1, entry.CloudAccount)
			}
			if entry.AllowExecCredential != nil && *entry.AllowExecCredential {
				return nil, fmt.Errorf("cluster %d: allowExecCredential is not used with cloudAccount targets", index+1)
			}
			if entry.CloudCluster == "" && entry.CloudNativeID == "" {
				return nil, fmt.Errorf("cluster %d: cloudAccount needs cloudCluster or cloudNativeID", index+1)
			}
			clusterName := entry.CloudCluster
			if clusterName == "" {
				clusterName = entry.CloudNativeID
			}
			if name == "" {
				name = acct.Provider + "/" + clusterName
			}
			region := ""
			if len(acct.Regions) > 0 {
				region = acct.Regions[0]
			}
			spec := app.CloudScanSpec{
				Provider: acct.Provider, Name: clusterName, Region: region, RoleARN: acct.RoleArn,
				AccessKeyID: acct.AccessKeyID, SecretAccessKeyRef: acct.SecretAccessKey,
				Parameters: map[string]string{},
			}
			spec.ClusterID = entry.CloudNativeID
			if acct.AccountID != "" {
				spec.Parameters["accountId"] = acct.AccountID
			}
			for k, v := range acct.Parameters {
				spec.Parameters[k] = v
			}
			if strings.HasPrefix(acct.ExternalID, "env:") || strings.HasPrefix(acct.ExternalID, "file:") {
				spec.ExternalIDRef = acct.ExternalID
			} else {
				// Literal ExternalId allowed in local admin YAML file (05 §3.1 rule 4).
				spec.ExternalID = acct.ExternalID
			}
			scan.Cloud = &spec
			scan.Kubeconfig, scan.Context, scan.AllowExecCredential = "", "", false
		}
		if name == "" {
			return nil, fmt.Errorf("cluster %d needs a name or a context", index+1)
		}
		clusters = append(clusters, web.Cluster{Name: name, Scan: scan, Schedule: entry.Schedule, Timezone: entry.Timezone, AuditLog: entry.AuditLog})
	}
	return clusters, nil
}

// readSecret reads a secret from where it is stored. A secret on the command
// line would be visible to every program on the computer.
func readSecret(source string) (string, error) {
	kind, name, _ := strings.Cut(source, ":")
	var value string
	switch {
	case kind == "env" && name != "":
		value = os.Getenv(name)
	case kind == "file" && name != "":
		file, err := os.Open(name)
		if err != nil {
			return "", err
		}
		defer file.Close()
		data, err := io.ReadAll(io.LimitReader(file, maxSecretBytes))
		if err != nil {
			return "", err
		}
		value = strings.TrimRight(string(data), "\r\n")
	default:
		return "", errors.New("write env:NAME or file:/path, and not the secret itself")
	}
	if value == "" {
		return "", fmt.Errorf("%s:%s is empty", kind, name)
	}
	return value, nil
}

func newUserCommand(output io.Writer) *cobra.Command {
	var directory, roleName string
	var fromInput bool
	create := &cobra.Command{
		Use:   "create NAME",
		Short: "Create an account that can sign in to the web console",
		Args:  cobra.ExactArgs(1),
		RunE: func(command *cobra.Command, arguments []string) error {
			role, err := auth.ParseRole(roleName)
			if err != nil {
				return fmt.Errorf("create user: %w", err)
			}
			password, err := askPassword(command.InOrStdin(), command.ErrOrStderr(), fromInput)
			if err != nil {
				return fmt.Errorf("create user: %w", err)
			}
			path, err := dataDirectory(directory)
			if err != nil {
				return err
			}
			if err := web.CreateUser(command.Context(), path, arguments[0], password, role); err != nil {
				return fmt.Errorf("create user: %w", err)
			}
			_, err = fmt.Fprintf(output, "Created %s with the role %s.\n", arguments[0], role)
			return err
		},
	}
	bindData(create, &directory)
	create.Flags().StringVar(&roleName, "role", string(store.RoleViewer), "role: viewer, analyst, or admin")
	create.Flags().BoolVar(&fromInput, "password-stdin", false, "read the password from standard input")
	command := &cobra.Command{Use: "user", Short: "Manage accounts of the web console"}
	command.AddCommand(create)
	return command
}

func askPassword(input io.Reader, prompt io.Writer, fromInput bool) (string, error) {
	if fromInput {
		line, err := bufio.NewReader(io.LimitReader(input, maxSecretBytes)).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		return strings.TrimRight(line, "\r\n"), nil
	}
	file, isFile := input.(*os.File)
	if !isFile || !term.IsTerminal(int(file.Fd())) {
		return "", errors.New("there is no terminal to ask for the password, so use --password-stdin")
	}
	ask := func(text string) (string, error) {
		fmt.Fprint(prompt, text)
		password, err := term.ReadPassword(int(file.Fd()))
		fmt.Fprintln(prompt)
		return string(password), err
	}
	first, err := ask("Password: ")
	if err != nil {
		return "", err
	}
	if err := auth.CheckPassword(first); err != nil {
		return "", err
	}
	second, err := ask("Password again: ")
	if err != nil {
		return "", err
	}
	if first != second {
		return "", errors.New("the two passwords are different")
	}
	return first, nil
}

func newAuditCommand(output io.Writer) *cobra.Command {
	var directory string
	verify := &cobra.Command{
		Use:   "verify",
		Short: "Check that no audit record was changed or removed",
		Args:  cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			path, err := dataDirectory(directory)
			if err != nil {
				return err
			}
			return verifyAudit(command.Context(), path, output)
		},
	}
	bindData(verify, &directory)
	command := &cobra.Command{Use: "audit", Short: "Work with the audit records of the web console"}
	command.AddCommand(verify)
	return command
}

func verifyAudit(ctx context.Context, directory string, output io.Writer) error {
	// Opening a missing database would create an empty one, which is always
	// intact.
	if _, err := os.Stat(directory); err != nil {
		return fmt.Errorf("verify audit records: %w", err)
	}
	return web.VerifyAudit(ctx, directory, output)
}
