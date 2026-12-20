package metrics

import (
	"context"
	"io"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/anAwesomeWave/simplified-vault/notification/internal/notification"
)

type fakeConsumer struct{ ready bool }

func (fakeConsumer) Run(context.Context) error { return nil }
func (c fakeConsumer) Ready() bool             { return c.ready }

func TestCountersAndUnknownTypes(t *testing.T) {
	m := New()
	m.EventProcessed("access.requested", notification.ResultHandled)
	m.EventProcessed("access.requested", notification.ResultHandled)
	m.EventProcessed("", notification.ResultInvalid)
	m.EventProcessed("attacker.controlled.value", notification.ResultInvalid)
	m.EmailAttempted(notification.ResultRetry)
	m.EmailAttempted(notification.ResultSent)

	if v := testutil.ToFloat64(m.events.WithLabelValues("access.requested", "handled")); v != 2 {
		t.Fatalf("handled = %v", v)
	}
	if v := testutil.ToFloat64(m.events.WithLabelValues("unknown", "invalid")); v != 2 {
		t.Fatalf("unknown invalid = %v", v)
	}
	if v := testutil.ToFloat64(m.emails.WithLabelValues("sent")); v != 1 {
		t.Fatalf("sent = %v", v)
	}
	// 6 типов (5 известных и unknown) x 3 результата созданы заранее, произвольных нет
	if n := testutil.CollectAndCount(m.events); n != 18 {
		t.Fatalf("events series = %d, want 18", n)
	}
}

func TestHandlerExportsConsumerReadiness(t *testing.T) {
	m := New()
	m.ObserveConsumer(fakeConsumer{ready: true})
	w := httptest.NewRecorder()
	m.Handler(slog.New(slog.NewTextHandler(io.Discard, nil))).ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	body := w.Body.String()
	for _, want := range []string{
		"vault_notification_consumer_ready 1",
		`vault_notification_emails_total{result="retry"} 0`,
		`vault_notification_events_total{result="handled",type="secret.viewed"} 0`,
		"go_goroutines",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics output lacks %q", want)
		}
	}
}
