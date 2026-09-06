package web

import (
	"context"
	"crypto/subtle"
	"github.com/sametsenturka/kubehunt/internal/ai"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/verification"
	"net/http"
	"strconv"
	"time"
)

type verificationView struct {
	Result           verification.Result
	Error, CheckedAt string
}

func verificationLabel(status string) string {
	switch status {
	case "CONFIGURATION_SUPPORTED", "SUPPORTED":
		return "✓ Verified"
	case "PARTIAL":
		return "◐ Partially verified"
	case "NOT_OBSERVED", "NOT_ASSESSED":
		return "! Not verified"
	default:
		return "○ Not checked"
	}
}

func verificationClass(status string) string {
	switch status {
	case "CONFIGURATION_SUPPORTED", "SUPPORTED":
		return "verified"
	case "PARTIAL":
		return "partial"
	case "NOT_OBSERVED", "NOT_ASSESSED":
		return "unverified"
	default:
		return "pending"
	}
}

func (d *dashboard) handleVerify(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/ai/verify" && r.URL.Path != "/paths/verify" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", 405)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBodyBytes)
	if r.ParseForm() != nil {
		http.Error(w, "invalid form", 400)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf_token")), []byte(d.csrfToken)) != 1 {
		http.Error(w, "invalid request token", 403)
		return
	}
	index, err := strconv.Atoi(r.PostForm.Get("path_index"))
	revision, revisionErr := strconv.ParseUint(r.PostForm.Get("revision"), 10, 64)
	d.mu.Lock()
	deterministic := r.URL.Path == "/paths/verify"
	expectedRevision, count := d.state.AIRevision, len(d.state.AIPaths)
	var paths []domain.Finding
	if deterministic {
		expectedRevision = d.state.ScanRevision
		if d.state.Result != nil {
			for _, finding := range d.state.Result.Findings {
				if len(finding.AttackPath) > 0 {
					paths = append(paths, finding)
				}
			}
		}
		count = len(paths)
	}
	if err != nil || revisionErr != nil || revision != expectedRevision || index < 0 || index >= count || d.state.Result == nil {
		d.mu.Unlock()
		http.Error(w, "path expired or invalid; reload the dashboard", 409)
		return
	}
	if d.state.Scanning || d.state.AIAnalyzing || d.state.Verifying {
		d.mu.Unlock()
		http.Error(w, "another operation is running", 409)
		return
	}
	var path ai.AttackPath
	var finding *domain.Finding
	if deterministic {
		selected := paths[index]
		finding = &selected
	} else {
		path = d.state.AIPaths[index]
	}
	cluster := d.state.Result.State.Cluster
	d.state.Verifying = true
	d.mu.Unlock()
	go d.verifyPath(index, path, finding, cluster)
	anchor := "/attack-paths#ai-attack-paths"
	if deterministic {
		anchor = "/attack-paths#attack-paths"
	}
	http.Redirect(w, r, anchor, http.StatusSeeOther)
}

func (d *dashboard) verifyPath(index int, path ai.AttackPath, finding *domain.Finding, cluster domain.ClusterMetadata) {
	ctx, cancel := context.WithTimeout(d.rootContext, 60*time.Second)
	defer cancel()
	fresh, err := d.scanner.Scan(ctx, d.scanOptions)
	view := verificationView{}
	if err != nil {
		view.Error = "Fresh Kubernetes collection failed. Verification is NOT_ASSESSED; check cluster connectivity and read permissions."
	} else if fresh.State.Cluster.Server != cluster.Server || fresh.State.Cluster.Name != cluster.Name || fresh.State.Cluster.Context != cluster.Context {
		view.Error = "Kubeconfig target changed. Verification is NOT_ASSESSED; run a new scan."
	} else {
		if finding != nil {
			view.Result, err = verification.VerifyFinding(*finding, fresh)
		} else {
			view.Result, err = verification.Verify(path, fresh.State)
		}
		if err != nil {
			view.Error = "Unable to build fresh relationship evidence. Verification is NOT_ASSESSED."
		}
	}
	view.CheckedAt = time.Now().UTC().Format(time.RFC3339)
	d.mu.Lock()
	defer d.mu.Unlock()
	// Replace the map so concurrently rendered snapshots stay immutable.
	previous := d.state.Verifications
	if finding != nil {
		previous = d.state.PathVerifications
	}
	updated := make(map[int]verificationView, len(previous)+1)
	for key, value := range previous {
		updated[key] = value
	}
	updated[index] = view
	if finding != nil {
		d.state.PathVerifications = updated
	} else {
		d.state.Verifications = updated
	}
	d.state.Verifying = false
}
