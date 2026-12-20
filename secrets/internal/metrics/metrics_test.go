package metrics

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

var discard = slog.New(slog.NewTextHandler(io.Discard, nil))

func TestNilMetricsRecordNothing(t *testing.T) {
	var m *Metrics
	m.ObserveRequest("GET /secrets", "GET", 200, time.Millisecond)
	m.SecretCreated()
	m.SecretOpened(OpenGranted)
	m.AccessDecided("approve")
	m.Revoked(RevokeSecret)
	m.CacheLookup(CacheHit)
	m.SetOutboxPending(1)
}

func TestOutboxWorkerKeepsLastValueOnError(t *testing.T) {
	m := New()
	calls := make(chan struct{}, 4)
	results := []error{nil, errors.New("database down")}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.OutboxWorker(func(ctx context.Context) (int64, error) {
			if _, ok := ctx.Deadline(); !ok {
				t.Error("count without timeout")
			}
			err := results[0]
			if len(results) > 1 {
				results = results[1:]
			}
			calls <- struct{}{}
			return 7, err
		}, 10*time.Millisecond, time.Second, discard)(ctx)
	}()
	<-calls
	<-calls
	cancel()
	<-done
	if body := get(t, m.Handler()); !strings.Contains(body, "vault_secrets_outbox_pending 7") {
		t.Fatalf("outbox gauge missing: %s", body)
	}
}

func TestServeWorkerServesOnlyMetrics(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m := New()
	m.ObserveRequest("", "PROPFIND", 418, time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); m.ServeWorker(listener, discard)(ctx) }()
	base := "http://" + listener.Addr().String()
	response, err := http.Get(base + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	_ = response.Body.Close()
	for _, want := range []string{`vault_secrets_http_requests_total{code="418",method="other",route="other"} 1`, "go_goroutines", "process_"} {
		if response.StatusCode != 200 || !strings.Contains(string(body), want) {
			t.Fatalf("metrics: %d lacks %q", response.StatusCode, want)
		}
	}
	if response, err = http.Get(base + "/health/live"); err != nil || response.StatusCode != 404 {
		t.Fatalf("metrics listener serves other paths: %v", err)
	}
	_ = response.Body.Close()
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("metrics server did not stop")
	}
	if conn, err := net.DialTimeout("tcp", listener.Addr().String(), 100*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Fatal("metrics listener still open")
	}
}

func get(t *testing.T, h http.Handler) string {
	t.Helper()
	server := &http.Server{Handler: h}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve(listener) }()
	defer func() { _ = server.Close() }()
	response, err := http.Get("http://" + listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	body, _ := io.ReadAll(response.Body)
	return string(body)
}
