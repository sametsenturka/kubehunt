package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"html/template"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"time"
)

// implicitTLS is the port on which the connection is encrypted from the start.
const implicitTLS = 465

func (sender *Sender) mail(ctx context.Context, config Config, password string, message Message) error {
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	body, err := mailBody(config, message)
	if err != nil {
		return err
	}
	connection, err := sender.dialer(config.Host).DialContext(ctx, "tcp", net.JoinHostPort(config.Host, strconv.Itoa(config.Port)))
	if err != nil {
		return reason(err)
	}
	defer connection.Close()
	deadline, _ := ctx.Deadline()
	if err := connection.SetDeadline(deadline); err != nil {
		return err
	}
	if config.Port == implicitTLS {
		connection = tls.Client(connection, sender.tls(config.Host))
	}
	client, err := smtp.NewClient(connection, config.Host)
	if err != nil {
		return fmt.Errorf("the mail server did not answer: %w", err)
	}
	defer client.Close()
	if config.Port != implicitTLS {
		if offered, _ := client.Extension("STARTTLS"); !offered {
			return errors.New("the mail server does not offer STARTTLS, and KubeHunt sends no mail without encryption")
		}
		if err := client.StartTLS(sender.tls(config.Host)); err != nil {
			return fmt.Errorf("the mail server has no valid certificate: %w", err)
		}
	}
	if config.Username != "" {
		if err := client.Auth(smtp.PlainAuth("", config.Username, password, config.Host)); err != nil {
			return errors.New("the mail server did not accept the user name and password")
		}
	}
	if err := client.Mail(config.From); err != nil {
		return fmt.Errorf("the mail server refused the sender: %w", err)
	}
	for _, address := range config.To {
		if err := client.Rcpt(address); err != nil {
			return fmt.Errorf("the mail server refused a recipient: %w", err)
		}
	}
	writer, err := client.Data()
	if err != nil {
		return fmt.Errorf("the mail server refused the message: %w", err)
	}
	if _, err := writer.Write(body); err != nil {
		return reason(err)
	}
	if err := writer.Close(); err != nil {
		return fmt.Errorf("the mail server refused the message: %w", err)
	}
	// The server has the message now. A failing goodbye must not send it again.
	_ = client.Quit()
	return nil
}

var mailPage = template.Must(template.New("mail").Parse(`<!doctype html><html lang="en"><body style="font-family:system-ui,sans-serif;color:#1b1f27;max-width:640px">
<h1 style="font-size:20px">{{.Title}}</h1><p>{{.Summary}}</p>{{if .Note}}<p style="white-space:pre-line">{{.Note}}</p>{{end}}
{{if .Findings}}<table style="border-collapse:collapse;width:100%">{{range .Findings}}<tr><td style="padding:6px 12px 6px 0;border-top:1px solid #d9dde4;vertical-align:top"><strong>{{.Severity}}</strong></td><td style="padding:6px 0;border-top:1px solid #d9dde4">{{if .URL}}<a href="{{.URL}}">{{.Title}}</a>{{else}}{{.Title}}{{end}}<br><span style="color:#5a6372">{{.Where}}</span></td></tr>{{end}}</table>{{end}}
{{if .Rest}}<p>{{if .List}}<a href="{{.List}}">{{.Rest}}</a>{{else}}{{.Rest}}{{end}}</p>{{end}}{{if .URL}}<p><a href="{{.URL}}">Open in KubeHunt</a></p>{{end}}</body></html>`))

type mailFinding struct {
	Finding
	Where string
}

func mailText(message Message) string {
	var text strings.Builder
	fmt.Fprintf(&text, "%s\n\n%s\n", message.Title(), message.Summary)
	if message.Note != "" {
		fmt.Fprintf(&text, "\n%s\n", message.Note)
	}
	for _, finding := range message.Findings {
		fmt.Fprintf(&text, "\n[%s] %s\n  %s\n", finding.Severity, oneLine(finding.Title), finding.where())
	}
	if rest := message.rest(); rest != "" {
		fmt.Fprintf(&text, "\n%s\n", rest)
	}
	if message.URL != "" {
		fmt.Fprintf(&text, "\nOpen in KubeHunt: %s\n", message.URL)
	}
	return text.String()
}

func mailBody(config Config, message Message) ([]byte, error) {
	var page, output bytes.Buffer
	var findings []mailFinding
	for _, finding := range message.Findings {
		findings = append(findings, mailFinding{finding, finding.where()})
	}
	if err := mailPage.Execute(&page, map[string]any{"Title": message.Title(), "Summary": message.Summary, "Note": message.Note, "Findings": findings, "Rest": message.rest(), "List": message.List, "URL": message.URL}); err != nil {
		return nil, err
	}
	parts := multipart.NewWriter(&output)
	_, domain, _ := strings.Cut(config.From, "@")
	for _, header := range [][2]string{
		{"From", config.From}, {"To", strings.Join(config.To, ", ")}, {"Subject", mime.QEncoding.Encode("utf-8", shorten(message.Title(), 200))}, {"Date", message.At.UTC().Format(time.RFC1123Z)},
		// The same ID for every attempt lets the reader drop a repetition.
		{"Message-ID", "<" + message.ID + "@" + domain + ">"}, {"Auto-Submitted", "auto-generated"}, {"MIME-Version", "1.0"}, {"Content-Type", "multipart/alternative; boundary=" + parts.Boundary()},
	} {
		fmt.Fprintf(&output, "%s: %s\r\n", header[0], header[1])
	}
	output.WriteString("\r\n")
	for _, item := range []struct{ kind, text string }{{"text/plain", mailText(message)}, {"text/html", page.String()}} {
		part, err := parts.CreatePart(textproto.MIMEHeader{"Content-Type": {item.kind + "; charset=utf-8"}, "Content-Transfer-Encoding": {"quoted-printable"}})
		if err != nil {
			return nil, err
		}
		writer := quotedprintable.NewWriter(part)
		if _, err := writer.Write([]byte(item.text)); err != nil {
			return nil, err
		}
		if err := writer.Close(); err != nil {
			return nil, err
		}
	}
	return output.Bytes(), parts.Close()
}
