package web

import (
	"context"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/ai"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// TestBrowserFixture serves two made-up clusters with 60 days of history, to look
// at the console in a browser. KUBEHUNT_FIXTURE holds the address.
func TestBrowserFixture(t *testing.T) {
	address := os.Getenv("KUBEHUNT_FIXTURE")
	if address == "" {
		t.Skip("set KUBEHUNT_FIXTURE=127.0.0.1:8090 to look at the console")
	}
	database, err := store.Open(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	console, err := newConsole(context.Background(), database, ai.NewOpenAICompatibleClient())
	if err != nil {
		t.Fatal(err)
	}
	console.history(t, 60, &shop{name: "production", seed: 1}, &shop{name: "staging", seed: 40})
	database.Now = time.Now
	listener, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("console at http://%s", address)
	server := &http.Server{Handler: console.handler, ReadHeaderTimeout: time.Second}
	time.AfterFunc(55*time.Minute, func() { _ = server.Close() })
	_ = server.Serve(listener)
}
