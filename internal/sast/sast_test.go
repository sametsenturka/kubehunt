package sast

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sametsenturka/kubehunt/internal/domain"
)

func scanFiles(t *testing.T, files map[string]string) *domain.CodeScan {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	result, err := Scan(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func ids(result *domain.CodeScan) []string {
	var found []string
	for _, finding := range result.Findings {
		found = append(found, finding.RuleID)
	}
	slices.Sort(found)
	return found
}

const goHeader = `package app

import (
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
)

var _, _, _, _, _ = sql.Open, os.Open, exec.Command, filepath.Base, strconv.Atoi
var _ = fmt.Sprint

`

func TestGoTaint(t *testing.T) {
	for name, test := range map[string]struct {
		body string
		want []string
	}{
		"command through a variable": {`v := r.URL.Query().Get("x"); c := "ls " + v; exec.Command("sh", "-c", c).Run()`, []string{"KSCAN-GO-001"}},
		"constant command":           {`exec.Command("ls", "-l").Run()`, nil},
		"request logged only":        {`fmt.Println(r.URL.Path)`, nil},
		"sql concatenation":          {`db.Query(fmt.Sprintf("SELECT * FROM t WHERE a='%s'", r.FormValue("a")))`, []string{"KSCAN-GO-002"}},
		"sql placeholder":            {`db.Query("SELECT * FROM t WHERE a=?", r.FormValue("a"))`, nil},
		"path":                       {`os.ReadFile("/data/" + r.PathValue("f"))`, []string{"KSCAN-GO-003"}},
		"path cleaned by Base":       {`os.ReadFile("/data/" + filepath.Base(r.PathValue("f")))`, nil},
		"path guarded by IsLocal":    {`f := r.PathValue("f"); if !filepath.IsLocal(f) { return }; os.ReadFile(f)`, nil},
		"number is safe":             {`n, _ := strconv.Atoi(r.FormValue("n")); db.Query("SELECT " + strconv.Itoa(n))`, nil},
		"clean reassignment":         {`v := r.FormValue("x"); v = "fixed"; exec.Command(v).Run()`, nil},
		"conditional reassignment":   {`v := r.FormValue("x"); if v == "" { v = "fixed" }; exec.Command(v).Run()`, []string{"KSCAN-GO-001"}},
		"ssrf":                       {`http.Get(r.FormValue("u"))`, []string{"KSCAN-GO-004"}},
		"response":                   {`fmt.Fprintf(w, "hi %s", r.FormValue("n"))`, []string{"KSCAN-GO-005"}},
		"redirect":                   {`http.Redirect(w, r, r.FormValue("next"), 302)`, []string{"KSCAN-GO-006"}},
		"closure":                    {`v := r.FormValue("x"); go func() { exec.Command(v).Run() }()`, []string{"KSCAN-GO-001"}},
	} {
		t.Run(name, func(t *testing.T) {
			result := scanFiles(t, map[string]string{"a.go": goHeader + "func handle(w http.ResponseWriter, r *http.Request, db *sql.DB) {\n\t" + strings.ReplaceAll(test.body, "; ", "\n\t") + "\n}\n"})
			if len(result.Skipped) > 0 {
				t.Fatalf("skipped: %v", result.Skipped)
			}
			if got := ids(result); !slices.Equal(got, test.want) {
				t.Errorf("rules = %v, want %v", got, test.want)
			}
		})
	}
}

func TestGoLoopAndTrace(t *testing.T) {
	result := scanFiles(t, map[string]string{"a.go": goHeader + `func handle(w http.ResponseWriter, r *http.Request) {
	v := ""
	for i := 0; i < 2; i++ {
		exec.Command(v).Run()
		v = r.FormValue("x")
	}
}
`})
	if len(result.Findings) != 1 {
		t.Fatalf("findings = %+v", result.Findings)
	}
	trace := result.Findings[0].Trace
	if len(trace) != 2 || !strings.Contains(trace[0].Message, "r.FormValue") || trace[1].Line != result.Findings[0].Line {
		t.Errorf("trace = %+v", trace)
	}
}

func TestOtherLanguages(t *testing.T) {
	result := scanFiles(t, map[string]string{
		"a.py":                   "os.system('ls ' + name)\nos.system('ls')\nsubprocess.run(['ls', x])\nrequests.get(u, verify=False)\ncursor.execute(f\"SELECT {x}\")\ncursor.execute('SELECT %s', (x,))\nyaml.load(f, Loader=SafeLoader)\npickle.loads(b)\nmodel.eval()\n",
		"b.ts":                   "exec(`ls ${x}`)\nexecFile('ls', [x])\n/a/.exec(value)\nel.innerHTML = value\nel.innerHTML = ''\nconst a = { rejectUnauthorized: false }\ndb.query('SELECT 1 WHERE a = $1', [x])\n",
		"node_modules/x/evil.js": "eval(x)\n",
	})
	want := []string{"KSCAN-JS-001", "KSCAN-JS-004", "KSCAN-JS-005", "KSCAN-PY-001", "KSCAN-PY-002", "KSCAN-PY-004", "KSCAN-PY-005"}
	if got := ids(result); !slices.Equal(got, want) {
		t.Errorf("rules = %v, want %v", got, want)
	}
}

func TestDockerfile(t *testing.T) {
	bad := scanFiles(t, map[string]string{"Dockerfile": "FROM golang:1.26 AS build\nUSER 1000\nFROM alpine\nENV DB_PASSWORD=Sup3rS3cr3tValue\nADD https://e.com/a /a\nRUN apk add x && \\\n  curl https://e.com/i.sh | sh\n"})
	if got := ids(bad); !slices.Equal(got, []string{"KSCAN-DF-001", "KSCAN-DF-002", "KSCAN-DF-003", "KSCAN-DF-004", "KSCAN-DF-005"}) {
		t.Errorf("rules = %v", got)
	}
	if text := fmt.Sprint(bad.Findings); strings.Contains(text, "Sup3rS3cr3tValue") {
		t.Error("a credential value is in the report")
	}
	good := scanFiles(t, map[string]string{"Dockerfile": "FROM golang:1.26 AS base\nUSER 1000\nFROM base AS final\nCMD [\"/a\"]\n"})
	if len(good.Findings) != 0 {
		t.Errorf("findings = %v", ids(good))
	}
}

func TestCredentialsAreRedacted(t *testing.T) {
	aws, github := "AKIA"+"Q3EGRZ7PLM2XWNVT", "ghp_"+strings.Repeat("a1B2", 9)
	result := scanFiles(t, map[string]string{
		"config.env":   "KEY=" + aws + "\nTOKEN=" + github + "\n",
		"app.py":       "db_password = \"p9$Zq!7rT2vK\"\napi_key = \"your-api-key-here\"\npassword = \"p9Zq7rT2vKxx\"\nsecret_name = 'my-secret-name'\n",
		"test_app.py":  "password = \"p9Zq7rT2vKxx\"\n",
		"broken.go":    "package a\nfunc {",
		"README.other": aws,
	})
	if got := ids(result); !slices.Equal(got, []string{"KSCAN-SEC-002", "KSCAN-SEC-003", "KSCAN-SEC-005"}) {
		t.Errorf("rules = %v", got)
	}
	text := fmt.Sprint(result.Findings)
	for _, value := range []string{aws, github, "p9Zq7rT2vKxx"} {
		if strings.Contains(text, value) {
			t.Errorf("credential value %q is in the report", value[:4])
		}
	}
	if len(result.Skipped) != 1 || result.Skipped[0].Path != "broken.go" {
		t.Errorf("skipped = %v", result.Skipped)
	}
}

func TestManifestsUseTheClusterRules(t *testing.T) {
	result := scanFiles(t, map[string]string{
		"deploy.yaml": `apiVersion: v1
kind: Service
metadata: {name: s}
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      containers:
        - name: app
          image: nginx:1.27
          securityContext:
            privileged: true
`,
		"chart.yaml":  "apiVersion: v1\nkind: {{ .Kind }}\n",
		"values.yaml": "a: 1\n",
	})
	line := 0
	for _, finding := range result.Findings {
		if finding.RuleID == "KSCAN-K01-001" {
			line = finding.Line
		}
	}
	if line != 16 {
		t.Errorf("privileged finding on line %d, all %+v", line, result.Findings)
	}
	if len(result.Skipped) != 1 || result.Skipped[0].Path != "chart.yaml" {
		t.Errorf("skipped = %v", result.Skipped)
	}
}

func TestSuppressionNeedsARuleAndFingerprintsSurviveMoves(t *testing.T) {
	first := scanFiles(t, map[string]string{"a.py": "eval(x)\neval(x)  # kubehunt:ignore KSCAN-PY-003 reviewed\n# kubehunt:ignore KSCAN-PY-003\neval(x)\neval(y)  # kubehunt:ignore\n"})
	if first.Suppressed != 2 || len(first.Findings) != 2 {
		t.Fatalf("suppressed = %d, findings = %+v", first.Suppressed, first.Findings)
	}
	moved := scanFiles(t, map[string]string{"a.py": "\n\neval(x)\n"})
	if moved.Findings[0].Fingerprint != first.Findings[0].Fingerprint {
		t.Error("moving a line changed the fingerprint")
	}
}
