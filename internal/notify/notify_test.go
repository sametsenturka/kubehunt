package notify

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/sametsenturka/kubehunt/internal/store"
)

var at = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

type request struct {
	headers http.Header
	body    []byte
}

// target is a webhook on this computer, which a sender must be allowed to use.
type target struct {
	*httptest.Server
	mu       sync.Mutex
	status   int
	requests []request
}

func newTarget(t *testing.T) *target {
	t.Helper()
	result := &target{status: http.StatusOK}
	result.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		result.mu.Lock()
		defer result.mu.Unlock()
		result.requests = append(result.requests, request{r.Header, body})
		if result.status == http.StatusFound {
			w.Header().Set("Location", "https://example.com/")
		}
		w.WriteHeader(result.status)
	}))
	t.Cleanup(result.Close)
	return result
}

func (target *target) answer(status int) {
	target.mu.Lock()
	defer target.mu.Unlock()
	target.status = status
}

func (target *target) got() []request {
	target.mu.Lock()
	defer target.mu.Unlock()
	return append([]request(nil), target.requests...)
}

func newSender(t *testing.T, server *httptest.Server, internal ...string) *Sender {
	t.Helper()
	allowed, err := ParseAllowed(internal)
	if err != nil {
		t.Fatal(err)
	}
	sender := &Sender{Secrets: Secrets{Directory: t.TempDir()}, Allowed: allowed, Now: func() time.Time { return at }}
	if server != nil {
		sender.Roots = x509.NewCertPool()
		sender.Roots.AddCert(server.Certificate())
	}
	return sender
}

func alarm() Message {
	value := 12.0
	return Message{ID: "event1", Kind: KindAlarm, Monitor: "Critical <findings> [prod]", Problems: []string{"kubehunt-a-1", "kubehunt-a-2"}, Summary: "12 new findings match this monitor.", Note: "Call <!channel> the platform team.", At: at, URL: "https://kubehunt.example.com/monitors/1", Value: &value, Total: 12, List: "https://kubehunt.example.com/findings?q=x",
		Findings: []Finding{{Title: "Privileged *container*", Severity: "critical", Cluster: "prod", Object: "Deployment/shop/web", Team: "payments", URL: "https://kubehunt.example.com/findings?open=1"}}}
}

func TestWebhookSignature(t *testing.T) {
	target := newTarget(t)
	sender := newSender(t, target.Server, "127.0.0.1")
	t.Setenv("KUBEHUNT_HOOK", "signing key")
	config := Config{URL: target.URL + "/hook?team=a", Secret: "env:KUBEHUNT_HOOK"}
	if err := sender.Send(t.Context(), Webhook, config, alarm()); err != nil {
		t.Fatal(err)
	}
	got := target.got()
	if len(got) != 1 || got[0].headers.Get("X-KubeHunt-Delivery") != "event1" {
		t.Fatalf("requests: %+v", got)
	}
	// This is the check from the README, written without the code above.
	stamp, sum, _ := strings.Cut(strings.TrimPrefix(got[0].headers.Get("X-KubeHunt-Signature"), "t="), ",v1=")
	mac := hmac.New(sha256.New, []byte("signing key"))
	mac.Write([]byte(stamp + "." + string(got[0].body)))
	if stamp != fmt.Sprint(at.Unix()) || sum != hex.EncodeToString(mac.Sum(nil)) {
		t.Fatalf("signature %q does not match", got[0].headers.Get("X-KubeHunt-Signature"))
	}
	var sent Message
	if err := json.Unmarshal(got[0].body, &sent); err != nil || sent.Total != 12 || sent.Findings[0].Object != "Deployment/shop/web" {
		t.Fatalf("body %s: %v", got[0].body, err)
	}
}

func TestInternalTargetsAreRefused(t *testing.T) {
	target := newTarget(t)
	_, port, _ := net.SplitHostPort(target.Listener.Addr().String())
	t.Setenv("KUBEHUNT_HOOK", "key")
	closedSender := newSender(t, target.Server)
	for _, address := range []string{"https://169.254.169.254/latest/meta-data", "https://localhost:" + port, target.URL, "https://[::ffff:127.0.0.1]:" + port, "https://10.0.0.1", "https://100.100.100.200", "https://0.0.0.0:" + port} {
		if err := closedSender.Send(t.Context(), Webhook, Config{URL: address, Secret: "env:KUBEHUNT_HOOK"}, alarm()); !errors.Is(err, ErrInternal) {
			t.Errorf("%s: %v", address, err)
		}
	}
	for _, address := range []string{"http://example.com", "https://user:password@example.com", "ftp://example.com", "https://", "file:///etc/passwd"} {
		if _, err := closedSender.Check(Webhook, Config{URL: address, Secret: "env:KUBEHUNT_HOOK"}); err == nil {
			t.Errorf("%s was accepted", address)
		}
	}
	if len(target.got()) != 0 {
		t.Fatal("a request reached an internal target")
	}
	// A redirect could point anywhere, so it is a failure.
	target.answer(http.StatusFound)
	open := newSender(t, target.Server, "127.0.0.0/8")
	if err := open.Send(t.Context(), Webhook, Config{URL: target.URL, Secret: "env:KUBEHUNT_HOOK"}, alarm()); err == nil || !strings.Contains(err.Error(), "302") {
		t.Errorf("redirect: %v", err)
	}
	for _, text := range []string{"::1", "fe80::1", "fd00:ec2::254", "64:ff9b::a9fe:a9fe", "2002:7f00:1::", "::ffff:10.0.0.1", "ff02::1", "255.255.255.255"} {
		if public(netip.MustParseAddr(text)) {
			t.Errorf("%s is not public", text)
		}
	}
	for _, text := range []string{"1.1.1.1", "2606:4700::1111"} {
		if !public(netip.MustParseAddr(text)) {
			t.Errorf("%s is public", text)
		}
	}
}

// fakeNames answers every lookup with the next address of the list, and then
// with the last one.
func fakeNames(t *testing.T, answers ...string) *net.Resolver {
	t.Helper()
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	go func() {
		buffer := make([]byte, 1500)
		for {
			size, from, err := server.ReadFrom(buffer)
			if err != nil {
				return
			}
			var message dnsmessage.Message
			if message.Unpack(buffer[:size]) != nil {
				continue
			}
			message.Response, message.Additionals = true, nil
			if question := message.Questions[0]; question.Type == dnsmessage.TypeA {
				message.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: question.Name, Class: question.Class}, Body: &dnsmessage.AResource{A: netip.MustParseAddr(answers[0]).As4()}}}
				if len(answers) > 1 {
					answers = answers[1:]
				}
			}
			data, _ := message.Pack()
			_, _ = server.WriteTo(data, from)
		}
	}()
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", server.LocalAddr().String())
	}}
}

func TestNamesOfInternalTargetsAreRefused(t *testing.T) {
	target := newTarget(t)
	_, port, _ := net.SplitHostPort(target.Listener.Addr().String())
	t.Setenv("KUBEHUNT_HOOK", "key")
	config := Config{URL: "https://hooks.example.test:" + port, Secret: "env:KUBEHUNT_HOOK"}
	sender := newSender(t, target.Server)
	sender.resolver = fakeNames(t, "10.1.2.3")
	if err := sender.Send(t.Context(), Webhook, config, alarm()); !errors.Is(err, ErrInternal) {
		t.Fatalf("private name: %v", err)
	}
	// The first lookup looks harmless, and the second one does not.
	sender.resolver = fakeNames(t, "1.1.1.1", "127.0.0.1")
	if first, err := sender.resolver.LookupHost(t.Context(), "hooks.example.test"); err != nil || first[0] != "1.1.1.1" {
		t.Fatal(first, err)
	}
	if err := sender.Send(t.Context(), Webhook, config, alarm()); !errors.Is(err, ErrInternal) {
		t.Fatalf("changing name: %v", err)
	}
	// The operator can allow a name.
	sender.Allowed, _ = ParseAllowed([]string{"Hooks.Example.test"})
	if err := sender.Send(t.Context(), Webhook, config, alarm()); errors.Is(err, ErrInternal) {
		t.Fatalf("allowed name: %v", err)
	}
	if len(target.got()) != 0 {
		t.Fatal("a request without a valid certificate was sent")
	}
	for _, bad := range []string{"", "https://a", "*.example.com", "10.0.0.0/99"} {
		if _, err := ParseAllowed([]string{bad}); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestSecrets(t *testing.T) {
	directory := t.TempDir()
	secrets := Secrets{Directory: directory}
	outside := filepath.Join(t.TempDir(), "outside")
	for path, text := range map[string]string{filepath.Join(directory, "token"): "value\n", outside: "other"} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(directory, "escape")); err != nil {
		t.Skip("no symbolic links here:", err)
	}
	t.Setenv("KUBEHUNT_TOKEN", "from env")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "never")
	for reference, want := range map[string]string{"file:" + filepath.Join(directory, "token"): "value", "env:KUBEHUNT_TOKEN": "from env"} {
		if got, err := secrets.Read(reference); err != nil || got != want {
			t.Errorf("%s: %q, %v", reference, got, err)
		}
	}
	for _, reference := range []string{"env:AWS_SECRET_ACCESS_KEY", "env:KUBEHUNT_", "env:KUBEHUNT_MISSING", "file:" + outside, "file:" + filepath.Join(directory, "escape"), "file:" + directory + "/../x", "file:" + directory, "secret", ""} {
		if got, err := secrets.Read(reference); err == nil {
			t.Errorf("%s was read: %q", reference, got)
		}
	}
}

func TestChannelBodies(t *testing.T) {
	message := alarm()
	slack := string(encode(slackBody(message)))
	for _, want := range []string{`\u0026lt;!channel\u0026gt;`, `and 11 more`, `Deployment/shop/web in prod, team payments`, `Critical \u003cfindings\u003e`} {
		if !strings.Contains(slack, want) {
			t.Errorf("Slack misses %q: %s", want, slack)
		}
	}
	teams := string(encode(teamsBody(message)))
	for _, want := range []string{`"version":"1.2"`, `application/vnd.microsoft.card.adaptive`, `\\[prod\\]`, `Privileged \\*container\\*`, `Action.OpenUrl`} {
		if !strings.Contains(teams, want) {
			t.Errorf("Teams misses %q: %s", want, teams)
		}
	}
	mail, err := mailBody(Config{From: "kubehunt@example.com", To: []string{"team@example.com"}}, Message{ID: "1", Kind: KindAlarm, Monitor: "a\r\nBcc: x@example.com", At: at}, nil)
	if err != nil || strings.Contains(string(mail), "\r\nBcc:") || !strings.Contains(string(mail), "Message-ID: <1@example.com>") {
		t.Errorf("mail %s: %v", mail, err)
	}
	for kind, config := range map[string]Config{Slack: {URL: "https://hooks.slack.com/services/secret"}, PagerDuty: {Secret: "key"}, Email: {Host: "mail", From: "a@b.c", To: []string{"x\r\ny@z"}}, "pigeon": {}} {
		if _, err := newSender(t, nil).Check(kind, config); err == nil {
			t.Errorf("%s accepted %+v", kind, config)
		}
	}
	if _, err := ParseConfig([]byte(`{"password":"x"}`)); err == nil {
		t.Error("an unknown field was accepted")
	}
}

func TestPagerDuty(t *testing.T) {
	target := newTarget(t)
	sender := newSender(t, target.Server, "127.0.0.1")
	t.Setenv("KUBEHUNT_PAGER", "routing key")
	before := pagers["us"]
	pagers["us"] = target.URL
	t.Cleanup(func() { pagers["us"] = before })
	config := Config{Secret: "env:KUBEHUNT_PAGER"}
	recovered := alarm()
	recovered.Kind = KindRecovered
	for _, message := range []Message{alarm(), alarm(), recovered, {ID: "s", Kind: KindSummary}, {ID: "t", Kind: KindTest, At: at}} {
		if err := sender.Send(t.Context(), PagerDuty, config, message); err != nil {
			t.Fatal(err)
		}
	}
	var events []string
	for _, item := range target.got() {
		var event struct {
			Key    string `json:"routing_key"`
			Action string `json:"event_action"`
			Dedup  string `json:"dedup_key"`
		}
		if err := json.Unmarshal(item.body, &event); err != nil || event.Key != "routing key" {
			t.Fatalf("%s: %v", item.body, err)
		}
		events = append(events, event.Action+" "+event.Dedup)
	}
	if got := strings.Join(events, ", "); got != "trigger kubehunt-a-2, trigger kubehunt-a-2, resolve kubehunt-a-1, resolve kubehunt-a-2, trigger t, resolve t" {
		t.Fatal(got)
	}
}

// mailServer takes one message, and offers encryption if it has a certificate.
func mailServer(t *testing.T, certificate *tls.Certificate) (address string, received chan string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	received = make(chan string, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { connection.Close() }()
		reader, secure, log := bufio.NewReader(connection), false, ""
		say := func(text string) { fmt.Fprintf(connection, "%s\r\n", text) }
		say("220 test")
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			log += line
			switch command, _, _ := strings.Cut(strings.TrimSpace(line), " "); command {
			case "EHLO":
				if certificate != nil && !secure {
					say("250-test\r\n250 STARTTLS")
				} else {
					say("250-test\r\n250 AUTH PLAIN")
				}
			case "STARTTLS":
				say("220 go")
				connection = tls.Server(connection, &tls.Config{Certificates: []tls.Certificate{*certificate}})
				reader, secure = bufio.NewReader(connection), true
			case "AUTH":
				say("235 ok")
			case "DATA":
				say("354 go")
				for {
					line, err := reader.ReadString('\n')
					if err != nil || line == ".\r\n" {
						break
					}
					log += line
				}
				say("250 taken")
				received <- log
			default:
				say("250 ok")
			}
		}
	}()
	return listener.Addr().String(), received
}

func TestMailNeedsEncryption(t *testing.T) {
	web := newTarget(t) // It lends its certificate for 127.0.0.1.
	sender := newSender(t, web.Server, "127.0.0.1")
	t.Setenv("KUBEHUNT_MAIL", "mail password")
	for _, certificate := range []*tls.Certificate{&web.TLS.Certificates[0], nil} {
		address, received := mailServer(t, certificate)
		config := Config{Host: "127.0.0.1", Username: "robot", Secret: "env:KUBEHUNT_MAIL", From: "kubehunt@example.com", To: []string{"team@example.com", "b@example.com"}}
		_, port, _ := net.SplitHostPort(address)
		fmt.Sscan(port, &config.Port)
		err := sender.Send(t.Context(), Email, config, alarm())
		if certificate == nil {
			if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
				t.Fatalf("without encryption: %v", err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		mail := <-received
		for _, want := range []string{"RCPT TO:<b@example.com>", "Subject: Alarm: Critical <findings> [prod]", "Privileged *container*", "and 11 more"} {
			if !strings.Contains(mail, want) {
				t.Errorf("mail misses %q: %s", want, mail)
			}
		}
	}
}

func newQueue(t *testing.T, target *target, directory string) (*Queue, *time.Time) {
	t.Helper()
	database, err := store.Open(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	now := at
	database.Now = func() time.Time { return now }
	t.Setenv("KUBEHUNT_HOOK", "key")
	return NewQueue(database, newSender(t, target.Server, "127.0.0.1")), &now
}

func (queue *Queue) add(t *testing.T, channel int64, messages ...Message) {
	t.Helper()
	if err := queue.Store.Write(t.Context(), func(tx *store.Tx) error {
		for _, message := range messages {
			if err := tx.QueueNotification(store.Notification{Event: message.ID, ChannelID: channel, Kind: message.Kind, Message: encode(message)}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func (queue *Queue) channel(t *testing.T, target *target) (id int64) {
	t.Helper()
	if err := queue.Store.Write(t.Context(), func(tx *store.Tx) (err error) {
		id, err = tx.CreateChannel(store.Channel{Name: "hook", Kind: Webhook, Config: encode(Config{URL: target.URL, Secret: "env:KUBEHUNT_HOOK"}), Enabled: true, CreatedBy: "test"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

func (queue *Queue) list(t *testing.T) []store.Notification {
	t.Helper()
	items, err := queue.Store.Notifications(t.Context(), store.NotificationFilter{})
	if err != nil {
		t.Fatal(err)
	}
	return items
}

func TestQueueTriesAgain(t *testing.T) {
	target := newTarget(t)
	target.answer(http.StatusInternalServerError)
	queue, now := newQueue(t, target, "")
	queue.add(t, queue.channel(t, target), alarm(), alarm())
	tries := func() int {
		t.Helper()
		if _, err := queue.Tick(t.Context()); err != nil {
			t.Fatal(err)
		}
		return len(target.got())
	}
	if tries() != 1 || tries() != 1 {
		t.Fatal("the second attempt must wait")
	}
	if item := queue.list(t)[0]; item.Status != store.NotificationQueued || !item.NextAt.Equal(now.Add(time.Minute)) || !strings.Contains(item.Problem, "500") {
		t.Fatalf("%+v", item)
	}
	*now = now.Add(time.Minute)
	target.answer(http.StatusOK)
	*now = now.Add(time.Second)
	if tries() != 2 || tries() != 2 {
		t.Fatal("the message must arrive once")
	}
	got := target.got()
	if got[0].headers.Get("X-KubeHunt-Delivery") != got[1].headers.Get("X-KubeHunt-Delivery") {
		t.Fatal("both attempts need the same ID")
	}
	if items := queue.list(t); len(items) != 1 || items[0].Status != store.NotificationSent || items[0].Attempts != 2 || items[0].Problem != "" {
		t.Fatalf("%+v", items)
	}
}

func TestQueueGivesUp(t *testing.T) {
	target := newTarget(t)
	target.answer(http.StatusBadGateway)
	queue, now := newQueue(t, target, "")
	queue.add(t, queue.channel(t, target), alarm())
	for range 20 {
		if _, err := queue.Tick(t.Context()); err != nil {
			t.Fatal(err)
		}
		*now = now.Add(time.Hour)
	}
	item := queue.list(t)[0]
	if len(target.got()) != 6 || item.Status != store.NotificationUndeliverable {
		t.Fatalf("%d attempts, %+v", len(target.got()), item)
	}
	events, err := queue.Store.SystemEvents(t.Context(), 0, 10)
	if err != nil || len(events) != 1 || events[0].Type != "notification.undeliverable" {
		t.Fatal(events, err)
	}
	target.answer(http.StatusOK)
	if err := queue.Store.Write(t.Context(), func(tx *store.Tx) error { return tx.RetryNotification(item.ID) }); err != nil {
		t.Fatal(err)
	}
	if _, err := queue.Tick(t.Context()); err != nil || queue.list(t)[0].Status != store.NotificationSent {
		t.Fatal("a person can send it again")
	}
}

func TestQueueSurvivesARestart(t *testing.T) {
	target, directory := newTarget(t), t.TempDir()
	queue, _ := newQueue(t, target, directory)
	queue.add(t, queue.channel(t, target), alarm())
	stopped, stop := context.WithCancel(t.Context())
	stop()
	if _, err := queue.Tick(stopped); err == nil {
		t.Fatal("a stopped queue must send nothing")
	}
	if err := queue.Store.Close(); err != nil {
		t.Fatal(err)
	}
	queue, _ = newQueue(t, target, directory)
	if _, err := queue.Tick(t.Context()); err != nil || len(target.got()) != 1 || queue.list(t)[0].Attempts != 1 {
		t.Fatalf("%v, %+v", err, queue.list(t))
	}
}

func TestMailCarriesAReport(t *testing.T) {
	content := bytes.Repeat([]byte("0123456789"), 40)
	sender := &Sender{Open: func(name string) (io.ReadCloser, error) {
		if name != "stored" {
			return nil, errors.New("missing")
		}
		return io.NopCloser(bytes.NewReader(content)), nil
	}}
	file, err := sender.attachment("stored")
	if err != nil {
		t.Fatal(err)
	}
	message := Message{ID: "1", Kind: KindReport, Monitor: "Weekly", Summary: "Open findings: 4.", At: at, File: &Attachment{Stored: "stored", Name: "weekly.html", Type: "text/html"}}
	body, err := mailBody(Config{From: "kubehunt@example.com", To: []string{"team@example.com"}}, message, file)
	if err != nil {
		t.Fatal(err)
	}
	received, err := mail.ReadMessage(bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	_, parameters, err := mime.ParseMediaType(received.Header.Get("Content-Type"))
	if err != nil {
		t.Fatal(err)
	}
	parts := multipart.NewReader(received.Body, parameters["boundary"])
	texts, err := parts.NextPart()
	if err != nil || !strings.HasPrefix(texts.Header.Get("Content-Type"), "multipart/alternative") {
		t.Fatal(texts, err)
	}
	attached, err := parts.NextPart()
	if err != nil || attached.FileName() != "weekly.html" {
		t.Fatal(attached, err)
	}
	if data, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, attached)); err != nil || !bytes.Equal(data, content) {
		t.Errorf("the file changed on its way: %d bytes, %v", len(data), err)
	}
	content = make([]byte, MaxAttachment+1)
	if _, err := sender.attachment("stored"); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("a file that no server accepts: %v", err)
	}
	if err := sender.Send(t.Context(), Slack, Config{URL: "env:KUBEHUNT_SLACK"}, message); err == nil {
		t.Error("a chat got a report")
	}
}
