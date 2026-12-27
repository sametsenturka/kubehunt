package web

import (
	"errors"
	"net/http"
	"slices"

	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/custom"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// ruleRoutes are the addresses for the rules of KubeHunt and the organization.
var ruleRoutes = []route{
	{http.MethodGet, "rules", auth.View, "", (*visit).apiChecks},
	{http.MethodPost, "rules", auth.Triage, "rule.create", (*visit).apiCreateCheck},
	{http.MethodPost, "rules/try", auth.Triage, "rule.try", (*visit).apiTryCheck},
	{http.MethodGet, "rules/export", auth.View, "", (*visit).handleExportRules},
	{http.MethodPost, "rules/import", auth.Triage, "rule.import", (*visit).apiImportChecks},
	{http.MethodGet, "rules/{id}", auth.View, "", (*visit).apiCheck},
	{http.MethodPut, "rules/{id}", auth.Triage, "rule.update", (*visit).apiUpdateCheck},
	{http.MethodDelete, "rules/{id}", auth.Configure, "rule.delete", (*visit).apiDeleteCheck},
	{http.MethodPut, "rules/{id}/state", auth.Configure, "rule.state", (*visit).apiCheckState},
	{http.MethodGet, "rules/{id}/versions", auth.View, "", (*visit).apiCheckVersions},
}

func (visit *visit) apiChecks() error {
	if err := visit.known(); err != nil {
		return err
	}
	if err := visit.needsEverything(); err != nil {
		return err
	}
	rows, err := visit.ruleRows()
	if err != nil {
		return err
	}
	return visit.json(http.StatusOK, list{Data: rows})
}

func (visit *visit) apiCheck() error {
	if err := visit.known(); err != nil {
		return err
	}
	if err := visit.needsEverything(); err != nil {
		return err
	}
	return visit.sendCheck(http.StatusOK, visit.r.PathValue("id"))
}

func (visit *visit) sendCheck(status int, id string) error {
	visit.organization = nil // The request can have changed the rules.
	rows, err := visit.ruleRows()
	if err != nil {
		return err
	}
	index := slices.IndexFunc(rows, func(row checkRow) bool { return row.ID == id })
	if index < 0 {
		return store.ErrNotFound
	}
	answer := struct {
		checkRow
		Description string             `json:"description,omitempty"`
		Remediation string             `json:"remediation,omitempty"`
		Techniques  []string           `json:"techniques,omitempty"`
		Definition  string             `json:"definition,omitempty"`
		Digest      string             `json:"digest,omitempty"`
		Author      string             `json:"author,omitempty"`
		Clusters    []store.RuleResult `json:"clusters,omitempty"`
	}{checkRow: rows[index]}
	if facts, builtin := visit.ruleFacts[id]; builtin {
		visit.w.Header().Set("ETag", etag(0))
		answer.Description, answer.Remediation, answer.Techniques = facts.Description, facts.Remediation, facts.Techniques
		return visit.json(status, answer)
	}
	item, err := visit.database.CustomRule(visit.ctx(), id)
	if err != nil {
		return err
	}
	rule := newOrganizationRule(item)
	answer.Description, answer.Remediation = rule.Description, rule.Remediation
	answer.Definition, answer.Digest, answer.Author = item.Definition, item.Digest, item.Author
	if answer.Clusters, err = visit.database.RuleResults(visit.ctx(), id); err != nil {
		return err
	}
	visit.w.Header().Set("ETag", etag(item.Revision))
	return visit.json(status, answer)
}

// refuseRule sends the places of the problems next to the message.
func refuseRule(err error) error {
	var problems custom.Problems
	if errors.As(err, &problems) {
		return &problem{status: http.StatusUnprocessableEntity, message: "The rule is not valid. " + problems[0].String(), fields: map[string]any{"problems": problems}}
	}
	return err
}

type sentDefinition struct {
	Definition string `json:"definition"`
	Note       string `json:"note"`
}

func (visit *visit) apiCreateCheck() error {
	var sent sentDefinition
	if err := visit.body(&sent); err != nil {
		return err
	}
	id, _, err := visit.storeRule("", 0, sent.Definition, sent.Note)
	if err != nil {
		return refuseRule(err)
	}
	visit.w.Header().Set("Location", apiPrefix+"rules/"+id)
	return visit.sendCheck(http.StatusCreated, id)
}

func (visit *visit) apiUpdateCheck() error {
	revision, err := visit.expectedVersion()
	if err != nil {
		return err
	}
	var sent sentDefinition
	if err := visit.body(&sent); err != nil {
		return err
	}
	id := visit.r.PathValue("id")
	if _, _, err := visit.storeRule(id, revision, sent.Definition, sent.Note); err != nil {
		return refuseRule(err)
	}
	return visit.sendCheck(http.StatusOK, id)
}

func (visit *visit) apiDeleteCheck() error {
	revision, err := visit.expectedVersion()
	if err != nil {
		return err
	}
	if err := visit.deleteCustomRule(visit.r.PathValue("id"), revision); err != nil {
		return err
	}
	visit.w.WriteHeader(http.StatusNoContent)
	return nil
}

func (visit *visit) apiCheckState() error {
	revision, err := visit.expectedVersion()
	if err != nil {
		return err
	}
	var sent struct {
		State string `json:"state"`
	}
	if err := visit.body(&sent); err != nil {
		return err
	}
	id := visit.r.PathValue("id")
	if err := visit.setRuleState(id, sent.State, revision); err != nil {
		return err
	}
	return visit.sendCheck(http.StatusOK, id)
}

func (visit *visit) apiCheckVersions() error {
	if err := visit.known(); err != nil {
		return err
	}
	if err := visit.needsEverything(); err != nil {
		return err
	}
	id := visit.r.PathValue("id")
	if _, err := visit.database.CustomRule(visit.ctx(), id); err != nil {
		return err
	}
	versions, err := visit.database.RuleVersions(visit.ctx(), id)
	if err != nil {
		return err
	}
	return visit.json(http.StatusOK, list{Data: versions})
}

func (visit *visit) apiTryCheck() error {
	if err := visit.needsRuleWriter(); err != nil {
		return err
	}
	var sent struct {
		Definition string `json:"definition"`
	}
	if err := visit.body(&sent); err != nil {
		return err
	}
	program, err := custom.Parse([]byte(sent.Definition))
	if err != nil {
		return refuseRule(err)
	}
	trial, err := visit.try(program)
	if err != nil {
		return err
	}
	return visit.json(http.StatusOK, trial)
}

func (visit *visit) apiImportChecks() error {
	var sent struct {
		Definitions string `json:"definitions"`
	}
	if err := visit.body(&sent); err != nil {
		return err
	}
	results, problems, err := visit.importRules([]byte(sent.Definitions))
	if err != nil {
		return err
	}
	if len(problems) > 0 {
		return &problem{status: http.StatusUnprocessableEntity, message: "Some rules are not valid, so none was stored.", fields: map[string]any{"rules": problems}}
	}
	return visit.json(http.StatusOK, list{Data: results})
}
