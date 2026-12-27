package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sametsenturka/kubehunt/internal/assistant"
	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/chart"
	"github.com/sametsenturka/kubehunt/internal/notify"
	"github.com/sametsenturka/kubehunt/internal/store"
)

const (
	investigationsPath = "/investigations"
	assistantPath      = "/settings/assistant"

	// assistantBytes keeps the answers of 12 tool calls inside the memory of a
	// usual model.
	assistantBytes  = 16 << 10
	longestQuestion = 1000
	longestModel    = 160
	// mostInvestigations limits how many run at the same time.
	mostInvestigations  = 4
	shownInvestigations = 50
	usualQuestion       = "Is this a real risk in this cluster, what could an attacker reach with it, and what should we do first?"
)

// investigators knows who uses the assistant at the moment.
type investigators struct {
	mu    sync.Mutex
	stops map[int64]context.CancelFunc
	// owners are the people with a running investigation. Each has one at most.
	owners map[int64]bool
}

// begin takes a place for a person, or explains why there is none.
func (running *investigators) begin(owner int64) error {
	running.mu.Lock()
	defer running.mu.Unlock()
	if running.stops == nil {
		running.stops, running.owners = map[int64]context.CancelFunc{}, map[int64]bool{}
	}
	if running.owners[owner] {
		return refuse(http.StatusConflict, "The assistant still works on another question of yours. Wait for it, or stop it.")
	}
	if len(running.owners) >= mostInvestigations {
		return refuse(http.StatusTooManyRequests, "%d other people use the assistant at the moment. Try again in a minute.", len(running.owners))
	}
	running.owners[owner] = true
	return nil
}

func (running *investigators) add(id int64, stop context.CancelFunc) {
	running.mu.Lock()
	defer running.mu.Unlock()
	running.stops[id] = stop
}

// stop ends the work on one question. The place gets free when it is done.
func (running *investigators) stop(id int64) {
	running.mu.Lock()
	defer running.mu.Unlock()
	if stop := running.stops[id]; stop != nil {
		stop()
	}
}

func (running *investigators) end(id, owner int64) {
	running.stop(id)
	running.mu.Lock()
	defer running.mu.Unlock()
	delete(running.stops, id)
	delete(running.owners, owner)
}

// opening is what a model gets before it asks anything.
type opening struct {
	Subject, Title string
	Cluster        string
	Data           string
	refs           []string
}

// subjectOf reads the finding or the asset that an investigation starts from.
func (visit *visit) subjectOf(subject string) (opening, error) {
	kind, id, _ := strings.Cut(subject, ":")
	result := opening{Subject: subject}
	name, field := "", ""
	switch kind {
	case "finding":
		item, err := visit.database.Finding(visit.ctx(), id, visit.access())
		if err != nil {
			return result, err
		}
		name, field, result.Cluster, result.Title = "get_finding", "id", item.ClusterID, item.Title
		if item.Object != "" {
			result.Title += " on " + item.Object
		}
	case "asset":
		number, err := strconv.ParseInt(id, 10, 64)
		if err != nil {
			return result, store.ErrNotFound
		}
		item, err := visit.database.Asset(visit.ctx(), number, visit.access())
		if err != nil {
			return result, err
		}
		name, field, result.Cluster, result.Title = "get_entity", "asset", item.ClusterID, item.Object
	default:
		return result, store.ErrNotFound
	}
	arguments, err := compact(map[string]string{field: subject, "cluster": result.Cluster})
	if err != nil {
		return result, err
	}
	answer, data, err := visit.use(findTool(name), arguments, assistantBytes)
	result.Data, result.refs = string(data), answer.refs
	return result, err
}

func (opening opening) message(question string) string {
	return "The person asks: " + question + "\n\nThe record to start from:\n" + opening.Data
}

// digest changes when anything changes that the person agreed to send.
func (opening opening) digest(model store.Assistant) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{model.URL, model.Model, assistant.Instructions, opening.Subject, opening.Data}, "\x00")))
	return hex.EncodeToString(sum[:])
}

type investigationRow struct {
	store.Investigation
	// Total counts the sentences, and Linked the ones with evidence.
	Total, Linked, Steps int
}

func (row investigationRow) StatusLabel() string {
	return map[string]string{store.InvestigationRunning: "Working", store.InvestigationDone: "Done", store.InvestigationFailed: "Failed", store.InvestigationStopped: "Stopped"}[row.Status]
}

func (row investigationRow) Host() string {
	if address, err := url.Parse(row.Endpoint); err == nil {
		return address.Host
	}
	return ""
}

func (row investigationRow) URL() string {
	return investigationsPath + "/" + strconv.FormatInt(row.ID, 10)
}

// claims are the sentences that need evidence. What the model does not know has
// none.
func claims(answer assistant.Answer) []assistant.Statement {
	return slices.Concat(answer.Known, answer.Impact, answer.Next)
}

func newInvestigationRow(item store.Investigation) (investigationRow, assistant.Answer, []assistant.Step, error) {
	var answer assistant.Answer
	var steps []assistant.Step
	if err := errors.Join(json.Unmarshal(item.Answer, &answer), json.Unmarshal(item.Steps, &steps)); err != nil {
		return investigationRow{}, answer, nil, err
	}
	row := investigationRow{Investigation: item, Steps: len(steps)}
	for _, statement := range claims(answer) {
		row.Total++
		if statement.Linked() {
			row.Linked++
		}
	}
	return row, answer, steps, nil
}

type investigationsView struct {
	framed
	Ready bool
	Rows  []investigationRow
	// Donut shows how much of what the model said has evidence.
	Donut template.HTML
	// Used shows which tools answered it.
	Used template.HTML
}

// investigateURL opens the form for a question about a finding or an asset.
func investigateURL(subject, cluster string) string {
	return investigationsPath + "/new?" + url.Values{"subject": {subject}, "cluster": {cluster}}.Encode()
}

func (visit *visit) handleInvestigations() error {
	model, err := visit.database.Assistant(visit.ctx())
	if err != nil {
		return err
	}
	items, err := visit.database.Investigations(visit.ctx(), visit.who.UserID, "", shownInvestigations)
	if err != nil {
		return err
	}
	view := &investigationsView{Ready: model.URL != ""}
	linked, total := 0, 0
	used := map[string]int{}
	for _, item := range items {
		row, _, steps, err := newInvestigationRow(item)
		if err != nil {
			return err
		}
		linked, total = linked+row.Linked, total+row.Total
		for _, step := range steps {
			used[step.Tool]++
		}
		view.Rows = append(view.Rows, row)
	}
	width := visit.contentWidth()
	if width >= narrowWidth {
		width = (width - gridGap) / 2
	}
	view.Donut = evidenceDonut(linked, total, width-cardWidth)
	var parts []chart.Part
	for index, tool := range tools {
		if used[tool.name] > 0 {
			parts = append(parts, chart.Part{Name: tool.title, Value: float64(used[tool.name]), Color: "color-" + strconv.Itoa(index+1)})
		}
	}
	if len(parts) > 0 {
		view.Used = chart.Donut(width-cardWidth, catalogDonut, "Tool calls by tool", "calls", parts)
	}
	return visit.show(page{name: "investigations", menu: "assistant", title: "Assistant", description: "Your questions to a language model. It reads with the same rights as you, changes nothing, and has to show its evidence."}, view)
}

func evidenceDonut(linked, total, width int) template.HTML {
	if total == 0 {
		return ""
	}
	var parts []chart.Part
	for _, part := range []chart.Part{{Name: "Linked", Value: float64(linked), Color: "color-1"}, {Name: "Unverified", Value: float64(total - linked), Color: "color-other"}} {
		if part.Value > 0 {
			parts = append(parts, part)
		}
	}
	return chart.Donut(width, catalogDonut, "Sentences by evidence", "sentences", parts)
}

type newInvestigationView struct {
	framed
	Ready   bool
	Opening opening
	Model   store.Assistant
	Host    string
	// Size is what leaves KubeHunt at the start, in bytes.
	Size         int
	Instructions string
	Tools        []tool
	Calls        int
	Question     string
	Digest       string
	// Changed is set if the data changed after the person agreed.
	Changed bool
	Earlier []investigationRow
}

// Text is the data as people can read it.
func (view newInvestigationView) Text() string {
	var value any
	if json.Unmarshal([]byte(view.Opening.Data), &value) != nil {
		return view.Opening.Data
	}
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return view.Opening.Data
	}
	return strings.NewReplacer(`\u003c`, "<", `\u003e`, ">", `\u0026`, "&").Replace(string(data))
}

func (tool tool) Title() string { return tool.title }

func (visit *visit) handleNewInvestigation() error {
	return visit.showNewInvestigation(visit.r.URL.Query().Get("subject"), usualQuestion, false)
}

func (visit *visit) showNewInvestigation(subject, question string, changed bool) error {
	model, err := visit.database.Assistant(visit.ctx())
	if err != nil {
		return err
	}
	start, err := visit.subjectOf(subject)
	if err != nil {
		return err
	}
	view := &newInvestigationView{Ready: model.URL != "", Opening: start, Model: model, Instructions: assistant.Instructions, Tools: tools, Calls: assistant.MaxCalls, Question: question, Digest: start.digest(model), Changed: changed}
	view.Size = len(assistant.Instructions) + len(start.message(question))
	if address, err := url.Parse(model.URL); err == nil {
		view.Host = address.Host
	}
	earlier, err := visit.database.Investigations(visit.ctx(), visit.who.UserID, subject, relatedLimit)
	if err != nil {
		return err
	}
	for _, item := range earlier {
		row, _, _, err := newInvestigationRow(item)
		if err != nil {
			return err
		}
		view.Earlier = append(view.Earlier, row)
	}
	return visit.show(page{name: "investigation-new", menu: "assistant", title: "Investigate", description: start.Title}, view)
}

func (visit *visit) handleStartInvestigation() error {
	question := strings.Join(strings.Fields(visit.form("question")), " ")
	if question == "" || len([]rune(question)) > longestQuestion {
		return refuse(http.StatusBadRequest, "Write a question with at most %d characters.", longestQuestion)
	}
	if visit.form("agree") != "yes" {
		return refuse(http.StatusBadRequest, "Nothing was sent. Agree to send the data first.")
	}
	model, err := visit.database.Assistant(visit.ctx())
	if err != nil {
		return err
	}
	if model.URL == "" {
		return refuse(http.StatusConflict, "An administrator has to choose a language model first.")
	}
	start, err := visit.subjectOf(visit.form("subject"))
	if err != nil {
		return err
	}
	if visit.form("digest") != start.digest(model) {
		return visit.showNewInvestigation(start.Subject, question, true)
	}
	if err := visit.assisting.begin(visit.who.UserID); err != nil {
		return err
	}
	item := store.Investigation{UserID: visit.who.UserID, ClusterID: start.Cluster, Subject: start.Subject, Title: start.Title, Question: question, Endpoint: model.URL, Model: model.Model}
	if err := visit.changeNamed("investigation", func() string { return strconv.FormatInt(item.ID, 10) }, store.Changes{"resource": set(start.Subject), "endpoint": set(model.URL), "model": set(model.Model)}, func(tx *store.Tx) (err error) {
		item.ID, err = tx.StartInvestigation(item)
		return err
	}); err != nil {
		visit.assisting.end(0, item.UserID)
		return err
	}
	ctx, stop := context.WithCancel(visit.root)
	visit.assisting.add(item.ID, stop)
	who := *visit.who
	visit.scans.Go(func() { visit.console.investigate(ctx, item, &who, model, start) })
	return visit.redirect(investigationsPath+"/"+strconv.FormatInt(item.ID, 10), "")
}

// investigate runs with the rights that the person had at the start.
func (console *console) investigate(ctx context.Context, item store.Investigation, who *auth.Principal, model store.Assistant, start opening) {
	defer console.assisting.end(item.ID, item.UserID)
	var steps []assistant.Step
	work := assistant.Investigation{
		Model: model.Model, Opening: start.message(item.Question), Refs: start.refs, Now: console.now,
		Use: func(ctx context.Context, name string, arguments json.RawMessage) (assistant.Reply, error) {
			asked, err := console.localVisit(ctx, who)
			if err != nil {
				return assistant.Reply{}, err
			}
			// Without another choice, the question is about the same cluster.
			index := slices.IndexFunc(asked.cluster.options, func(option option) bool { return option.ID == item.ClusterID })
			if index < 0 {
				return assistant.Reply{}, errors.New("the cluster is gone")
			}
			asked.cluster.All, asked.cluster.option = false, asked.cluster.options[index]
			answer, data, err := asked.useAndRecord(findTool(name), arguments, assistantBytes, "assistant.call")
			if ctx.Err() != nil {
				return assistant.Reply{}, ctx.Err()
			}
			if err != nil {
				return assistant.Reply{Problem: asked.toolProblem(name, err)}, nil
			}
			return assistant.Reply{Text: string(data), Refs: answer.refs, Count: answer.Count}, nil
		},
		Send: func(ctx context.Context, body []byte) ([]byte, error) { return console.askModel(ctx, model, body) },
		Progress: func(step assistant.Step) {
			steps = append(steps, step)
			if err := console.database.SaveInvestigationSteps(ctx, item.ID, steps); err != nil && ctx.Err() == nil {
				slog.Error("cannot save the steps of an investigation", "investigation", item.ID, "error", err)
			}
		},
	}
	for _, tool := range tools {
		work.Tools = append(work.Tools, assistant.Tool{Name: tool.name, Description: tool.description, Input: tool.input})
	}
	answer, tokens, err := work.Run(ctx)
	if ctx.Err() != nil {
		return // Somebody stopped it, or KubeHunt ends.
	}
	status, problem := store.InvestigationDone, ""
	if err != nil {
		status, problem = store.InvestigationFailed, capitalize(err.Error())+"."
	}
	if err := console.database.Write(ctx, func(tx *store.Tx) error { return tx.EndInvestigation(item.ID, status, problem, answer, tokens) }); err != nil {
		slog.Error("cannot save an investigation", "investigation", item.ID, "error", err)
	}
}

// askModel sends one request to the provider of the organization. It tries again
// if the provider is only busy.
func (console *console) askModel(ctx context.Context, model store.Assistant, body []byte) ([]byte, error) {
	sender := *console.queue.Sender
	sender.Patience = assistant.MaxTime
	headers, key := map[string]string{}, ""
	if model.Secret != "" {
		var err error
		if key, err = sender.Secrets.Read(model.Secret); err != nil {
			return nil, errors.New("KubeHunt cannot read the key of the provider, so an administrator has to check the settings of the assistant")
		}
		headers["Authorization"] = "Bearer " + key
	}
	for attempt := 0; ; attempt++ {
		answer, err := sender.Request(ctx, http.MethodPost, strings.TrimRight(model.URL, "/")+"/chat/completions", body, headers)
		var refused *notify.StatusError
		if !errors.As(err, &refused) {
			return answer.Body, err
		}
		if attempt == 2 || refused.Status != http.StatusTooManyRequests && refused.Status < 500 {
			return nil, modelProblem(refused.Status, answer.Body, key)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(min(max(refused.RetryAfter, 2*time.Second), 20*time.Second)):
		}
	}
}

// modelProblem explains a refused request without the key.
func modelProblem(status int, body []byte, key string) error {
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return fmt.Errorf("the provider refused the key with status %d", status)
	}
	var answer struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = json.Unmarshal(body, &answer) // Not every provider explains itself.
	text := strings.Join(strings.Fields(answer.Error.Message), " ")
	if key != "" {
		text = strings.ReplaceAll(text, key, "[key]")
	}
	if letters := []rune(text); len(letters) > 300 {
		text = string(letters[:300]) + "…"
	}
	if text == "" {
		return fmt.Errorf("the provider answered with status %d", status)
	}
	return fmt.Errorf("the provider answered with status %d: %s", status, strings.TrimSuffix(text, "."))
}

// evidenceLink is a record behind a sentence.
type evidenceLink struct{ Kind, Text, URL string }

// evidence finds a record again. A person who lost the right to see it, or who
// comes back after it was removed, gets no link.
func (visit *visit) evidence(ref string) (evidenceLink, error) {
	kind, id, _ := strings.Cut(ref, ":")
	number, _ := strconv.ParseInt(id, 10, 64)
	link := evidenceLink{Kind: capitalize(kind), Text: "no longer available"}
	var err error
	switch kind {
	case "finding":
		var item store.Finding
		if item, err = visit.database.Finding(visit.ctx(), id, visit.access()); err == nil {
			link.Text, link.URL = item.Title, "/findings?"+url.Values{"open": {item.ID}, "cluster": {item.ClusterID}}.Encode()
			if item.Object != "" {
				link.Text += ", " + item.Object
			}
		}
	case "asset":
		var item store.Entity
		if item, err = visit.database.Asset(visit.ctx(), number, visit.access()); err == nil {
			link.Text, link.URL = item.Object, "/catalog/"+id+"?"+url.Values{"cluster": {item.ClusterID}}.Encode()
		}
	case "signal":
		if !visit.access().All {
			return link, nil
		}
		var item store.AuditSignal
		if item, err = visit.database.Signal(visit.ctx(), number); err == nil {
			link.Text, link.URL = item.Title+", "+item.Identity, signalsPath+"/"+id+"?"+url.Values{"cluster": {item.ClusterID}}.Encode()
		}
	}
	if errors.Is(err, store.ErrNotFound) {
		err = nil
	}
	return link, err
}

type statementView struct {
	assistant.Statement
	Links []evidenceLink
	// Marked says that nobody can check the sentence.
	Marked bool
}

type answerPart struct {
	Title, Hint string
	Statements  []statementView
	// Gaps is what KubeHunt itself knows that nobody looked at.
	Gaps []toolGap
	// Complete is set if the last scan assessed every rule.
	Complete bool
}

type stepView struct {
	assistant.Step
	Title string
}

type investigationView struct {
	framed
	Row     investigationRow
	Back    evidenceLink
	Parts   []answerPart
	Steps   []stepView
	Cut     bool
	Donut   template.HTML
	Cases   []store.Case
	NewCase string
	Again   string
	Calls   int
}

func (visit *visit) investigation() (store.Investigation, error) {
	id, err := visit.pathID("id")
	if err != nil {
		return store.Investigation{}, err
	}
	item, err := visit.database.Investigation(visit.ctx(), visit.who.UserID, id)
	if err != nil {
		return item, err
	}
	// An answer quotes the subject, so it goes away together with the right to
	// see it.
	link, err := visit.evidence(item.Subject)
	if err == nil && link.URL == "" && !visit.access().All {
		err = store.ErrNotFound
	}
	return item, err
}

func (visit *visit) handleInvestigation() error {
	item, err := visit.investigation()
	if err != nil {
		return err
	}
	view := &investigationView{Calls: assistant.MaxCalls, Again: investigateURL(item.Subject, item.ClusterID)}
	row, answer, steps, err := newInvestigationRow(item)
	if err != nil {
		return err
	}
	view.Row, view.Cut = row, answer.Cut
	if view.Back, err = visit.evidence(item.Subject); err != nil {
		return err
	}
	for _, step := range steps {
		name := step.Tool
		if tool := findTool(name); tool != nil {
			name = tool.title
		}
		view.Steps = append(view.Steps, stepView{step, name})
	}
	if visit.r.Header.Get("X-Kubehunt-Part") == "progress" && item.Running() {
		visit.write(http.StatusOK, "investigation-progress", view)
		return nil
	}
	if item.Status == store.InvestigationDone {
		if view.Parts, err = visit.answerParts(item, answer); err != nil {
			return err
		}
		view.Donut = evidenceDonut(row.Linked, row.Total, 320-cardWidth)
		if view.Cases, err = visit.database.Cases(visit.ctx(), store.CaseFilter{Access: visit.caseAccess(auth.Triage), Statuses: keep(store.CaseStatuses, func(status string) bool { return status != store.CaseClosed }), Limit: shownInvestigations}); err != nil {
			return err
		}
		if id, found := strings.CutPrefix(item.Subject, findingRef("")); found {
			view.NewCase = caseURL(id)
		}
	}
	return visit.show(page{name: "investigation", menu: "assistant", title: item.Title, description: item.Question}, view)
}

func (visit *visit) answerParts(item store.Investigation, answer assistant.Answer) ([]answerPart, error) {
	parts := []answerPart{{Title: "What is known"}, {Title: "What is not known"}, {Title: "Possible impact"}, {Title: "Suggested steps"}}
	links := map[string]evidenceLink{}
	for index, statements := range [][]assistant.Statement{answer.Known, answer.Unknown, answer.Impact, answer.Next} {
		for _, statement := range statements {
			// Nothing can prove a gap, unless the model names a record for it.
			shown := statementView{Statement: statement, Marked: !statement.Linked() && (index != 1 || statement.Dropped > 0)}
			for _, ref := range statement.Evidence {
				link, known := links[ref]
				if !known {
					var err error
					if link, err = visit.evidence(ref); err != nil {
						return nil, err
					}
					links[ref] = link
				}
				shown.Links = append(shown.Links, link)
			}
			parts[index].Statements = append(parts[index].Statements, shown)
		}
	}
	asked := *visit
	index := slices.IndexFunc(asked.cluster.options, func(option option) bool { return option.ID == item.ClusterID })
	if index >= 0 {
		asked.cluster.All, asked.cluster.option = false, asked.cluster.options[index]
		scans, _, err := asked.toolScans()
		if err != nil {
			return nil, err
		}
		for _, scan := range scans {
			parts[1].Gaps, parts[1].Complete = scan.NotAssessed, len(scan.NotAssessed) == 0
		}
	}
	return parts, nil
}

func (visit *visit) handleStopInvestigation() error {
	item, err := visit.investigation()
	if err != nil {
		return err
	}
	if err := visit.change("investigation", strconv.FormatInt(item.ID, 10), nil, func(tx *store.Tx) error {
		return tx.EndInvestigation(item.ID, store.InvestigationStopped, "You stopped the assistant.", assistant.Answer{}, item.Tokens)
	}); err != nil {
		return err
	}
	visit.assisting.stop(item.ID)
	return visit.redirect(investigationsPath+"/"+strconv.FormatInt(item.ID, 10), "")
}

func (visit *visit) handleDeleteInvestigation() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	if err := visit.change("investigation", strconv.FormatInt(id, 10), nil, func(tx *store.Tx) error { return tx.DeleteInvestigation(visit.who.UserID, id) }); err != nil {
		return err
	}
	return visit.redirect(investigationsPath, "deleted")
}

// noteOf writes an answer as the note of a case. The marks stay in it, because
// other people read the case later.
func (visit *visit) noteOf(item store.Investigation, parts []answerPart) string {
	head := fmt.Sprintf("# Answer of a language model\n%s, %s. The question was: %s\nA person has to check it. Linked sentences name a record that exists, and can still be wrong.\n", item.Model, item.CreatedAt.In(visit.zone).Format("2 Jan 2006 15:04"), item.Question)
	var text strings.Builder
	text.WriteString(head)
	for _, part := range parts {
		if len(part.Statements) == 0 {
			continue
		}
		text.WriteString("\n# " + part.Title + "\n")
		for _, statement := range part.Statements {
			line := "- "
			if statement.Marked {
				line += "Unverified: "
			}
			line += statement.Text
			for index, link := range statement.Links {
				line += map[bool]string{true: " (", false: "; "}[index == 0] + link.Text
			}
			if len(statement.Links) > 0 {
				line += ")"
			}
			if text.Len()+len(line) > 3800 {
				text.WriteString("- The answer goes on in the assistant.\n")
				return text.String()
			}
			text.WriteString(line + "\n")
		}
	}
	return strings.TrimSpace(text.String())
}

func (visit *visit) handleInvestigationToCase() error {
	item, err := visit.investigation()
	if err != nil {
		return err
	}
	if item.Status != store.InvestigationDone {
		return refuse(http.StatusConflict, "There is no answer yet.")
	}
	id, err := strconv.ParseInt(visit.form("case"), 10, 64)
	if err != nil {
		return refuse(http.StatusBadRequest, "Choose a case.")
	}
	_, answer, _, err := newInvestigationRow(item)
	if err != nil {
		return err
	}
	parts, err := visit.answerParts(item, answer)
	if err != nil {
		return err
	}
	if err := visit.writeNote(id, 0, visit.noteOf(item, parts)); err != nil {
		return err
	}
	return visit.redirect(caseLink(id), "noted")
}

type assistantView struct {
	framed
	Model   store.Assistant
	Secrets string
	// Trial says how a test went.
	Trial *assistantTrial
}

type assistantTrial struct{ Problem string }

func (visit *visit) handleAssistant() error {
	model, err := visit.database.Assistant(visit.ctx())
	if err != nil {
		return err
	}
	return visit.showAssistant(model, nil)
}

func (visit *visit) showAssistant(model store.Assistant, trial *assistantTrial) error {
	return visit.show(page{name: "assistant-settings", title: "Assistant", description: "The language model that people can ask about a finding, an asset, or an attack path."}, &assistantView{Model: model, Secrets: visit.queue.Sender.Secrets.Directory, Trial: trial})
}

func (visit *visit) handleSaveAssistant() error {
	model := store.Assistant{URL: strings.TrimRight(visit.form("url"), "/"), Model: visit.form("model"), Secret: visit.form("secret")}
	if err := notify.CheckAddress(model.URL); err != nil {
		return refuse(http.StatusBadRequest, "%s.", capitalize(err.Error()))
	}
	if address, err := url.Parse(model.URL); err != nil || address.RawQuery != "" || address.Fragment != "" || len(model.URL) > 512 {
		return refuse(http.StatusBadRequest, "The address must have at most 512 characters, and nothing after a question mark or a number sign.")
	}
	if model.Model == "" || len(model.Model) > longestModel {
		return refuse(http.StatusBadRequest, "Write the name of the model with at most %d characters.", longestModel)
	}
	if model.Secret != "" {
		if err := visit.queue.Sender.Secrets.Check(model.Secret); err != nil {
			return refuse(http.StatusBadRequest, "%s.", capitalize(err.Error()))
		}
	}
	before, err := visit.database.Assistant(visit.ctx())
	if err != nil {
		return err
	}
	if err := visit.change("setting", "assistant", store.Changes{"endpoint": changed(before.URL, model.URL), "model": changed(before.Model, model.Model)}, func(tx *store.Tx) error { return tx.SetAssistant(model) }); err != nil {
		return err
	}
	return visit.redirect(assistantPath, "saved")
}

func (visit *visit) handleRemoveAssistant() error {
	before, err := visit.database.Assistant(visit.ctx())
	if err != nil {
		return err
	}
	if err := visit.change("setting", "assistant", store.Changes{"endpoint": changed(before.URL, ""), "model": changed(before.Model, "")}, func(tx *store.Tx) error { return tx.SetAssistant(store.Assistant{}) }); err != nil {
		return err
	}
	return visit.redirect(assistantPath, "deleted")
}

// handleTestAssistant asks the model to use a tool. It sends nothing about a
// cluster.
func (visit *visit) handleTestAssistant() error {
	model, err := visit.database.Assistant(visit.ctx())
	if err != nil {
		return err
	}
	if model.URL == "" {
		return refuse(http.StatusConflict, "Save the settings first.")
	}
	ctx, cancel := context.WithTimeout(visit.ctx(), tryTimeout)
	defer cancel()
	used := false
	trial := assistant.Investigation{
		Model: model.Model, Opening: "This is a test of the connection. Call the tool check once. Then answer with the JSON object, with one sentence in unknown.", Now: visit.console.now, Progress: func(assistant.Step) {},
		Tools: []assistant.Tool{{Name: "check", Description: "Returns the word fine.", Input: map[string]any{"type": "object", "properties": map[string]any{}}}},
		Use: func(context.Context, string, json.RawMessage) (assistant.Reply, error) {
			used = true
			return assistant.Reply{Text: "fine", Count: 1}, nil
		},
		Send: func(ctx context.Context, body []byte) ([]byte, error) { return visit.askModel(ctx, model, body) },
	}
	result := &assistantTrial{}
	switch _, _, err := trial.Run(ctx); {
	case ctx.Err() != nil:
		result.Problem = fmt.Sprintf("The model did not answer within %d seconds.", int(tryTimeout/time.Second))
	case err != nil:
		result.Problem = capitalize(err.Error()) + "."
	case !used:
		result.Problem = "The model answered, but it did not use a tool. Choose a model that supports tool calls."
	}
	if err := visit.record("setting", "assistant", store.Changes{"endpoint": set(model.URL), "model": set(model.Model)}); err != nil {
		return err
	}
	return visit.showAssistant(model, result)
}
