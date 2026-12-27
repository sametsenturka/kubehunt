package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/mail"
	"slices"
	"strings"
	"time"
)

// The kinds of channel.
const (
	Email     = "email"
	Slack     = "slack"
	Teams     = "teams"
	PagerDuty = "pagerduty"
	Webhook   = "webhook"
)

// Kinds lists the kinds in the order of the form.
var Kinds = []string{Email, Slack, Teams, PagerDuty, Webhook}

const maxRecipients = 50

var pagers = map[string]string{"us": "https://events.pagerduty.com/v2/enqueue", "eu": "https://events.eu.pagerduty.com/v2/enqueue"}

// Config says how to reach a channel. Which fields it needs depends on the kind.
type Config struct {
	// URL is the address of a webhook. The addresses of Slack and Teams are
	// secrets, so there it is a reference to one.
	URL string `json:"url,omitempty"`
	// Secret refers to the signing key, the routing key, or the password.
	Secret string `json:"secret,omitempty"`
	// Region is the service region of PagerDuty: us or eu.
	Region   string   `json:"region,omitempty"`
	Host     string   `json:"host,omitempty"`
	Port     int      `json:"port,omitempty"`
	Username string   `json:"username,omitempty"`
	From     string   `json:"from,omitempty"`
	To       []string `json:"to,omitempty"`
}

// Sender delivers messages.
type Sender struct {
	Secrets Secrets
	Allowed Allowed
	// Roots replaces the certificate authorities of the system.
	Roots *x509.CertPool
	Now   func() time.Time
	// Patience replaces the usual time for one request.
	Patience time.Duration
	// Open reads an attachment by its stored name.
	Open func(name string) (io.ReadCloser, error)

	resolver *net.Resolver // The one of the system if nil.
}

// ParseConfig reads a stored or sent config, and refuses unknown fields.
func ParseConfig(data []byte) (Config, error) {
	var config Config
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil {
		return config, errors.New("the settings of the channel cannot be read")
	}
	return config, nil
}

// Check explains what is wrong with a config, and removes the fields that its
// kind does not use.
func (sender *Sender) Check(kind string, config Config) (Config, error) {
	reference := func(what, value string, needed bool) error {
		if value == "" && !needed {
			return nil
		}
		if _, _, err := sender.Secrets.name(value); err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		return nil
	}
	switch kind {
	case Slack, Teams:
		return Config{URL: config.URL}, reference("webhook address", config.URL, true)
	case PagerDuty:
		if config.Region == "" {
			config.Region = "us"
		}
		if pagers[config.Region] == "" {
			return config, errors.New("the region must be us or eu")
		}
		return Config{Region: config.Region, Secret: config.Secret}, reference("integration key", config.Secret, true)
	case Webhook:
		if _, err := link(config.URL); err != nil {
			return config, err
		}
		return Config{URL: config.URL, Secret: config.Secret}, reference("signing key", config.Secret, true)
	case Email:
		config = Config{Host: strings.TrimSpace(config.Host), Port: config.Port, Username: config.Username, Secret: config.Secret, From: config.From, To: config.To}
		if config.Host == "" || strings.ContainsAny(config.Host, "/: \r\n") {
			return config, errors.New("write the host name of the mail server without a port")
		}
		if config.Port == 0 {
			config.Port = 587
		}
		if config.Port < 1 || config.Port > 65535 {
			return config, errors.New("the port of the mail server is not valid")
		}
		if len(config.To) == 0 || len(config.To) > maxRecipients {
			return config, fmt.Errorf("write 1 to %d recipients", maxRecipients)
		}
		for _, address := range append(slices.Clone(config.To), config.From) {
			if parsed, err := mail.ParseAddress(address); err != nil || parsed.Address != address {
				return config, fmt.Errorf("%q is not a mail address such as security@example.com", address)
			}
		}
		return config, reference("password", config.Secret, config.Username != "")
	}
	return config, fmt.Errorf("a channel is one of: %s", strings.Join(Kinds, ", "))
}

// Send makes one attempt.
func (sender *Sender) Send(ctx context.Context, kind string, config Config, message Message) error {
	config, err := sender.Check(kind, config)
	if err != nil {
		return err
	}
	if kind != Email && message.File != nil {
		return errors.New("only an email channel can send a report")
	}
	secret := ""
	reference := config.Secret
	if kind == Slack || kind == Teams {
		reference = config.URL
	}
	if reference != "" {
		if secret, err = sender.Secrets.Read(reference); err != nil {
			return fmt.Errorf("cannot read the secret: %w", err)
		}
	}
	switch kind {
	case Slack:
		return sender.post(ctx, secret, encode(slackBody(message)), nil)
	case Teams:
		return sender.post(ctx, secret, encode(teamsBody(message)), nil)
	case PagerDuty:
		return sender.page(ctx, config, secret, message)
	case Webhook:
		body := encode(message)
		return sender.post(ctx, config.URL, body, map[string]string{"X-KubeHunt-Delivery": message.ID, "X-KubeHunt-Signature": Sign(secret, sender.Now(), body)})
	}
	if len(message.To) > 0 {
		config.To = message.To
	}
	return sender.mail(ctx, config, secret, message)
}

func encode(value any) []byte {
	data, err := json.Marshal(value)
	if err != nil {
		panic(fmt.Sprintf("encode message: %v", err)) // Only plain data types reach this function.
	}
	return data
}

// Sign returns the signature header of a webhook. It covers the time, so an old
// request cannot be sent again.
func Sign(secret string, at time.Time, body []byte) string {
	stamp := at.Unix()
	sum := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(sum, "%d.", stamp)
	sum.Write(body)
	return fmt.Sprintf("t=%d,v1=%s", stamp, hex.EncodeToString(sum.Sum(nil)))
}

var slackText = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

func slackBody(message Message) map[string]any {
	type object = map[string]any
	section := func(text string) object {
		return object{"type": "section", "text": object{"type": "mrkdwn", "text": shorten(text, 2900)}}
	}
	named := func(text, url string) string {
		text = slackText.Replace(oneLine(text))
		if url == "" {
			return text
		}
		return "<" + url + "|" + strings.ReplaceAll(text, "|", "/") + ">"
	}
	blocks := []object{{"type": "header", "text": object{"type": "plain_text", "text": shorten(message.Title(), 150)}}, section(slackText.Replace(message.Summary))}
	if message.Note != "" {
		blocks = append(blocks, section(slackText.Replace(message.Note)))
	}
	if len(message.Findings) > 0 {
		var lines []string
		for _, finding := range message.Findings {
			lines = append(lines, "• *"+slackText.Replace(finding.Severity)+"* "+named(shorten(finding.Title, 120), finding.URL)+"\n   "+slackText.Replace(shorten(finding.where(), 120)))
		}
		if rest := message.rest(); rest != "" {
			lines = append(lines, named(rest, message.List))
		}
		blocks = append(blocks, section(strings.Join(lines, "\n")))
	}
	if message.URL != "" {
		blocks = append(blocks, section(named("Open in KubeHunt", message.URL)))
	}
	return object{"text": slackText.Replace(message.Title()), "blocks": blocks}
}

var cardText = strings.NewReplacer(`\`, `\\`, "[", `\[`, "]", `\]`, "*", `\*`, "_", `\_`, "`", "\\`")

func teamsBody(message Message) map[string]any {
	type object = map[string]any
	color := map[string]string{KindAlarm: "Attention", KindWarning: "Warning", KindRecovered: "Good"}[message.Kind]
	if color == "" {
		color = "Default"
	}
	block := func(text string, more object) object {
		result := object{"type": "TextBlock", "text": text, "wrap": true}
		for name, value := range more {
			result[name] = value
		}
		return result
	}
	body := []object{block(cardText.Replace(message.Title()), object{"size": "Large", "weight": "Bolder", "color": color}), block(cardText.Replace(message.Summary), nil)}
	if message.Note != "" {
		body = append(body, block(cardText.Replace(message.Note), nil))
	}
	for _, finding := range message.Findings {
		title := cardText.Replace(shorten(oneLine(finding.Title), 120))
		if finding.URL != "" {
			title = "[" + title + "](" + finding.URL + ")"
		}
		body = append(body, block("**"+cardText.Replace(finding.Severity)+"** "+title, object{"spacing": "Medium"}), block(cardText.Replace(shorten(finding.where(), 120)), object{"isSubtle": true, "spacing": "None"}))
	}
	if rest := message.rest(); rest != "" {
		body = append(body, block(rest, nil))
	}
	card := object{"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.2", "body": body}
	if message.URL != "" {
		card["actions"] = []object{{"type": "Action.OpenUrl", "title": "Open in KubeHunt", "url": message.URL}}
	}
	return object{"type": "message", "attachments": []object{{"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": nil, "content": card}}}
}

// page opens or closes incidents. The key of a problem stays the same, so a
// second attempt changes the same incident.
func (sender *Sender) page(ctx context.Context, config Config, key string, message Message) error {
	type object = map[string]any
	resolve := func(problems ...string) error {
		for _, problem := range problems {
			if err := sender.post(ctx, pagers[config.Region], encode(object{"routing_key": key, "event_action": "resolve", "dedup_key": problem}), nil); err != nil {
				return err
			}
		}
		return nil
	}
	switch message.Kind {
	case KindRecovered:
		return resolve(message.Problems...)
	case KindSummary:
		return nil // It needs no action, so it must not wake anyone.
	}
	severity := map[string]string{KindAlarm: "critical", KindWarning: "warning", KindNoData: "warning"}[message.Kind]
	if severity == "" {
		severity = "info"
	}
	event := object{"routing_key": key, "event_action": "trigger", "client": "KubeHunt", "payload": object{
		"summary": shorten(message.Title()+". "+oneLine(message.Summary), 1024), "source": "KubeHunt", "severity": severity, "timestamp": message.At.UTC().Format(time.RFC3339),
		"custom_details": object{"summary": message.Summary, "note": message.Note, "total": message.Total, "findings": message.Findings},
	}}
	// The newest problem is the one that the message is about.
	event["dedup_key"] = message.ID
	if len(message.Problems) > 0 {
		event["dedup_key"] = message.Problems[len(message.Problems)-1]
	}
	if message.URL != "" {
		event["client_url"] = message.URL
	}
	if err := sender.post(ctx, pagers[config.Region], encode(event), nil); err != nil || message.Kind != KindTest {
		return err
	}
	return resolve(message.ID)
}
