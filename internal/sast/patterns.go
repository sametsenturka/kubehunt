package sast

import (
	"math"
	"regexp"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/domain"
)

// pattern is a line-based check for languages without a data-flow analysis.
type pattern struct {
	rule
	match *regexp.Regexp
	// unless removes known safe forms.
	unless *regexp.Regexp
}

const requestNote = " The check reads one line at a time and does not follow data flow."

var pythonPatterns = []pattern{
	{rule{"KSCAN-PY-001", "Shell command built from variables", domain.SeverityHigh, "medium", "CWE-78", "A shell runs a command that is not a fixed string." + requestNote, "Call subprocess.run with an argument list and without shell=True."}, regexp.MustCompile(`\bos\.(?:system|popen)\s*\(\s*(?:f["']|[^"')\s])|\bos\.(?:system|popen)\s*\(.*["']\s*(?:%|\+|\.format)|\bsubprocess\.\w+\s*\(\s*(?:f["']|[^"'\[\s]).*shell\s*=\s*True|\bsubprocess\.\w+\s*\(.*["']\s*(?:%|\+|\.format).*shell\s*=\s*True`), nil},
	{rule{"KSCAN-PY-002", "SQL query built with string formatting", domain.SeverityHigh, "medium", "CWE-89", "A SQL statement is assembled with string formatting." + requestNote, "Use placeholders and pass the values as query parameters."}, regexp.MustCompile(`(?i)\.execute(?:many)?\s*\(\s*(?:f["'].*\{|["'].*\b(?:select|insert|update|delete)\b.*["']\s*(?:%|\+|\.format))`), nil},
	{rule{"KSCAN-PY-003", "Dynamic code execution", domain.SeverityHigh, "medium", "CWE-95", "eval or exec runs a value that is not a fixed string." + requestNote, "Parse data with json.loads or ast.literal_eval."}, regexp.MustCompile(`(?:^|[^\w.])(?:eval|exec)\s*\(\s*(?:f["']|[^"')\s])`), nil},
	{rule{"KSCAN-PY-004", "Unsafe deserialization", domain.SeverityHigh, "medium", "CWE-502", "Loading this format can run code that the data contains.", "Use JSON for untrusted data, and yaml.safe_load for YAML."}, regexp.MustCompile(`\b(?:pickle|cPickle|dill|marshal|shelve)\.(?:loads?|open)\s*\(|\byaml\.(?:load|load_all|unsafe_load)\s*\(`), regexp.MustCompile(`SafeLoader`)},
	{rule{"KSCAN-PY-005", "TLS certificate verification is disabled", domain.SeverityHigh, "high", "CWE-295", "The client accepts any server certificate.", "Remove verify=False. Pass the path of a private CA bundle when the server needs one."}, regexp.MustCompile(`\bverify\s*=\s*False\b|\bssl\._create_unverified_context\b|\bCERT_NONE\b`), nil},
	{rule{"KSCAN-PY-006", "Weak hash function", domain.SeverityLow, "medium", "CWE-328", "MD5 and SHA-1 do not resist collisions.", "Use SHA-256 for integrity. Use a password hashing function for passwords."}, regexp.MustCompile(`\bhashlib\.(?:md5|sha1)\s*\(`), regexp.MustCompile(`usedforsecurity\s*=\s*False`)},
	{rule{"KSCAN-PY-007", "Debug mode is enabled", domain.SeverityMedium, "medium", "CWE-489", "A web framework debugger can run code for anyone who reaches it.", "Turn debug mode off outside local development."}, regexp.MustCompile(`\.run\s*\(.*\bdebug\s*=\s*True\b|^\s*DEBUG\s*=\s*True\b`), nil},
	{rule{"KSCAN-PY-008", "Predictable temporary file", domain.SeverityLow, "high", "CWE-377", "Another process can create the file before this program opens it.", "Use tempfile.mkstemp or NamedTemporaryFile."}, regexp.MustCompile(`\btempfile\.mktemp\s*\(`), nil},
}

var scriptPatterns = []pattern{
	{rule{"KSCAN-JS-001", "Shell command built from variables", domain.SeverityHigh, "medium", "CWE-78", "A shell runs a command that is not a fixed string." + requestNote, "Call execFile or spawn with an argument list and without a shell."}, regexp.MustCompile("(?:\\bchild_process\\.|\\bcp\\.|(?:^|[^\\w.]))(?:exec|execSync)\\s*\\(\\s*(?:`[^`]*\\$\\{|[\"'][^\"']*[\"']\\s*\\+)"), nil},
	{rule{"KSCAN-JS-002", "SQL query built with string formatting", domain.SeverityHigh, "medium", "CWE-89", "A SQL statement is assembled with string formatting." + requestNote, "Use placeholders and pass the values as query parameters."}, regexp.MustCompile("(?i)\\.(?:query|execute|raw)\\s*\\(\\s*(?:`[^`]*\\b(?:select|insert|update|delete)\\b[^`]*\\$\\{|[\"'][^\"']*\\b(?:select|insert|update|delete)\\b[^\"']*[\"']\\s*\\+)"), nil},
	{rule{"KSCAN-JS-003", "Dynamic code execution", domain.SeverityHigh, "medium", "CWE-95", "eval or Function runs a value that is not a fixed string." + requestNote, "Parse data with JSON.parse, and replace dynamic code with a lookup table."}, regexp.MustCompile("(?:^|[^\\w.])eval\\s*\\(\\s*[^\"'`)\\s]|\\bnew\\s+Function\\s*\\("), nil},
	{rule{"KSCAN-JS-004", "Unescaped value written as HTML", domain.SeverityMedium, "low", "CWE-79", "A value that is not a fixed string is written as HTML." + requestNote, "Use textContent, or sanitize the HTML with a maintained library."}, regexp.MustCompile("\\.(?:innerHTML|outerHTML)\\s*\\+?=\\s*(?:[^=\"'`\\s]|`[^`]*\\$\\{)|\\bdocument\\.write(?:ln)?\\s*\\(\\s*[^\"')\\s]|\\bdangerouslySetInnerHTML\\s*="), regexp.MustCompile(`(?i)sanitize|trustedTypes`)},
	{rule{"KSCAN-JS-005", "TLS certificate verification is disabled", domain.SeverityHigh, "high", "CWE-295", "The client accepts any server certificate.", "Remove the setting. Pass a private CA in the ca option when the server needs one."}, regexp.MustCompile(`\brejectUnauthorized\s*:\s*false\b|NODE_TLS_REJECT_UNAUTHORIZED["'\]]*\s*[=:]\s*["']?0`), nil},
	{rule{"KSCAN-JS-006", "Weak hash function", domain.SeverityLow, "medium", "CWE-328", "MD5 and SHA-1 do not resist collisions.", "Use SHA-256 for integrity. Use a password hashing function for passwords."}, regexp.MustCompile(`\bcreateHash\s*\(\s*["'](?:md5|sha1)["']`), nil},
}

func scanPatterns(file *source, patterns []pattern, comment string) {
	for index, line := range file.lines {
		if strings.HasPrefix(strings.TrimSpace(line), comment) || len(line) > 2000 {
			continue
		}
		for _, item := range patterns {
			position := item.match.FindStringIndex(line)
			if position == nil || (item.unless != nil && item.unless.MatchString(line)) {
				continue
			}
			file.report(item.rule, index+1, position[0]+1)
		}
	}
}

var (
	dockerUser   = rule{"KSCAN-DF-001", "Image runs as root", domain.SeverityMedium, "high", "CWE-250", "The final stage does not switch to a user other than root.", "Create a user and add a USER instruction with a numeric ID to the final stage."}
	dockerTag    = rule{"KSCAN-DF-002", "Base image is not pinned", domain.SeverityLow, "high", "CWE-1357", "The base image has no tag, or uses latest, so its content can change between builds.", "Pin the base image to a version and a digest."}
	dockerPipe   = rule{"KSCAN-DF-003", "Downloaded script runs without verification", domain.SeverityMedium, "high", "CWE-494", "The build runs a downloaded script without checking its content.", "Download a fixed version, verify its checksum, and then run it."}
	dockerSecret = rule{"KSCAN-DF-004", "Credential in a build instruction", domain.SeverityHigh, "medium", "CWE-522", "ARG and ENV values stay in the image history.", "Pass the value with a BuildKit secret mount."}
	dockerAdd    = rule{"KSCAN-DF-005", "Remote file added without a checksum", domain.SeverityMedium, "high", "CWE-494", "ADD downloads a remote file without checking its content.", "Add --checksum, or download the file and verify it in a RUN instruction."}

	pipeToShell  = regexp.MustCompile(`\b(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b`)
	remoteSource = regexp.MustCompile(`(?:^|\s)https?://`)
	secretName   = regexp.MustCompile(`(?i)(?:password|passwd|secret|token|api_?key|private_?key|credential)`)
)

func scanDockerfile(file *source) {
	// stages maps a build stage to the user it ends with.
	stages := map[string]string{}
	user, stage, userLine, fromLine := "", "", 0, 0
	final := false
	for index := 0; index < len(file.lines); index++ {
		start := index + 1
		text := strings.TrimSpace(file.lines[index])
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		for strings.HasSuffix(text, "\\") && index+1 < len(file.lines) {
			index++
			if next := strings.TrimSpace(file.lines[index]); !strings.HasPrefix(next, "#") {
				text = strings.TrimSuffix(text, "\\") + " " + next
			}
		}
		instruction, rest, _ := strings.Cut(text, " ")
		rest = strings.TrimSpace(rest)
		switch strings.ToUpper(instruction) {
		case "FROM":
			final, userLine, fromLine = true, 0, start
			fields := strings.Fields(rest)
			for len(fields) > 0 && strings.HasPrefix(fields[0], "--") {
				fields = fields[1:]
			}
			if len(fields) == 0 {
				continue
			}
			base := fields[0]
			inherited, isStage := stages[strings.ToLower(base)]
			user = inherited
			if strings.Contains(base, "nonroot") {
				user = "nonroot"
			}
			stage = ""
			if len(fields) == 3 && strings.EqualFold(fields[1], "as") {
				stage = strings.ToLower(fields[2])
				stages[stage] = user
			}
			if isStage || base == "scratch" || strings.Contains(base, "$") || strings.Contains(base, "@") {
				continue
			}
			name := base[strings.LastIndex(base, "/")+1:]
			if _, tag, tagged := strings.Cut(name, ":"); !tagged || tag == "latest" {
				file.report(dockerTag, start, 1)
			}
		case "USER":
			user, userLine = rest, start
			if stage != "" {
				stages[stage] = user
			}
		case "RUN":
			if pipeToShell.MatchString(rest) {
				file.report(dockerPipe, start, 1)
			}
		case "ADD":
			if remoteSource.MatchString(rest) && !strings.Contains(rest, "--checksum=") {
				file.report(dockerAdd, start, 1)
			}
		case "ENV", "ARG":
			for _, pair := range strings.Fields(rest) {
				name, value, assigned := strings.Cut(pair, "=")
				if assigned && secretName.MatchString(name) && !placeholder(value) && !strings.HasSuffix(strings.ToUpper(name), "_FILE") {
					finding := file.report(dockerSecret, start, 1)
					finding.Snippet = strings.ToUpper(instruction) + " " + name + "=[redacted]"
					break
				}
			}
		}
	}
	name, _, _ := strings.Cut(user, ":")
	if final && (name == "" || name == "root" || name == "0") {
		line := fromLine
		if userLine > 0 {
			line = userLine
		}
		file.report(dockerUser, line, 1)
	}
}

var credentialPatterns = []struct {
	rule
	match *regexp.Regexp
}{
	{credential("KSCAN-SEC-001", "Private key in a file", "high", domain.SeverityCritical), regexp.MustCompile(`-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----`)},
	{credential("KSCAN-SEC-002", "AWS access key ID in a file", "high", domain.SeverityHigh), regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{credential("KSCAN-SEC-003", "GitHub token in a file", "high", domain.SeverityCritical), regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b`)},
	{credential("KSCAN-SEC-004", "Service credential in a file", "high", domain.SeverityHigh), regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}|\bAIza[0-9A-Za-z_-]{35}\b|\bsk_live_[0-9A-Za-z]{20,}|\bnpm_[A-Za-z0-9]{36}\b|\bglpat-[A-Za-z0-9_-]{20,}`)},
}

var assignedCredential = regexp.MustCompile(`(?i)["']?\b([a-z0-9_.-]*(?:password|passwd|secret|api_?key|access_?token|auth_?token|private_?key))["']?\s*(?::=|=|:)\s*["']([^"'\s]{8,})["']`)
var assignedRule = credential("KSCAN-SEC-005", "Possible hardcoded credential", "low", domain.SeverityMedium)

func credential(id, title, confidence string, severity domain.Severity) rule {
	return rule{id, title, severity, confidence, "CWE-798", "A credential in a file is available to everyone who can read the repository and its history. The value is not included in this report.", "Revoke the credential, then load a new one from a secret manager at run time."}
}

// scanCredentials reports positions only. Values never leave this function.
func scanCredentials(file *source) {
	for index, line := range file.lines {
		if len(line) > 5000 {
			continue
		}
		known := false
		for _, item := range credentialPatterns {
			position := item.match.FindStringIndex(line)
			if position == nil || strings.Contains(line, "EXAMPLE") {
				continue
			}
			known = true
			finding := file.report(item.rule, index+1, position[0]+1)
			finding.Snippet = "[redacted]"
		}
		if known || isTest(file.path) {
			continue
		}
		match := assignedCredential.FindStringSubmatchIndex(line)
		if match == nil {
			continue
		}
		name, value := line[match[2]:match[3]], line[match[4]:match[5]]
		if placeholder(value) || entropy(value) < 3 {
			continue
		}
		finding := file.report(assignedRule, index+1, match[0]+1)
		finding.Snippet = name + " = [redacted]"
	}
}

var placeholderText = regexp.MustCompile(`(?i)^$|^["']{2}$|\$|\{\{|<.*>|%\(|example|changeme|change_me|placeholder|your[-_]|xxxx|dummy|redacted|^(?:true|false|null|none)$|^https?://|^/|^[a-z]+(?:[._-][a-z]+)*$`)

// placeholder accepts references, paths, and plain words, which are far more
// often names of credentials than credentials.
func placeholder(value string) bool { return placeholderText.MatchString(strings.Trim(value, `"'`)) }

func entropy(value string) float64 {
	counts := map[rune]float64{}
	total := 0.0
	for _, character := range value {
		counts[character]++
		total++
	}
	result := 0.0
	for _, count := range counts {
		result -= count / total * math.Log2(count/total)
	}
	return result
}

var labelSecret = regexp.MustCompile(`(?i)passw(?:or)?d|passphrase|secret|token|api[-_.]?key|access[-_.]?key|private[-_.]?key|credential`)

// LooksSecret reports whether a named value is probably a credential, so that it
// must not be stored or shown.
func LooksSecret(name, value string) bool {
	for _, item := range credentialPatterns {
		if item.match.MatchString(value) {
			return true
		}
	}
	return labelSecret.MatchString(name) && !placeholder(value) && len(value) > 5
}
