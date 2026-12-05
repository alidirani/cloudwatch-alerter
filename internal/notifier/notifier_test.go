package notifier

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sesv2"
	"golang.org/x/time/rate"

	"github.com/alidirani/cloudwatch-alerter/internal/models"
)

var fired = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

func alert(sev models.Severity) models.Alert {
	return models.Alert{Rule: "cpu_high", Title: "CPU high", Subject: "api", Severity: sev, Status: models.StatusFiring,
		Value: 93.25, Threshold: 85, Operator: ">", Unit: "percent", Description: "Check the deploy.",
		Runbook: "https://wiki.example.com/cpu", FiredAt: fired}
}

type hook struct {
	srv     *httptest.Server
	bodies  []string
	paths   []string
	answers []int // status codes to return in order; 200 after they run out
	n       atomic.Int32
}

func newHook(t *testing.T, answers ...int) *hook {
	h := &hook{answers: answers}
	h.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		h.bodies = append(h.bodies, string(b))
		h.paths = append(h.paths, r.URL.Path)
		i := int(h.n.Add(1)) - 1
		if i < len(h.answers) {
			if h.answers[i] == http.StatusTooManyRequests {
				w.Header().Set("Retry-After", "1")
			}
			w.WriteHeader(h.answers[i])
		}
	}))
	t.Cleanup(h.srv.Close)
	return h
}

func slack(h *hook) *Slack {
	return &Slack{Client: h.srv.Client(), Webhook: h.srv.URL + "/normal", WebhookUrg: h.srv.URL + "/urgent",
		Footer: "acme", Attempts: 3, Backoff: 10 * time.Millisecond, Now: func() time.Time { return fired.Add(65 * time.Minute) }}
}

func TestSlackMessage(t *testing.T) {
	h := newHook(t)
	if err := slack(h).Notify(context.Background(), Notification{Kind: Firing, Alerts: []models.Alert{alert(models.SeverityWarning)}}); err != nil {
		t.Fatal(err)
	}
	var m SlackMessage
	if err := json.Unmarshal([]byte(h.bodies[0]), &m); err != nil {
		t.Fatal(err)
	}
	if h.paths[0] != "/normal" || m.Text != ":warning: Warning: CPU high on api" {
		t.Fatalf("path %s, text %q", h.paths[0], m.Text)
	}
	want := "*CPU high* on `api`\nValue 93.2% (alert when > 85.0%), for 1h5m.\nCheck the deploy.\n<https://wiki.example.com/cpu|Runbook>"
	if m.Attachments[0].Text != want || m.Attachments[0].Footer != "acme" || m.Attachments[0].Color != "#FFA500" {
		t.Fatalf("attachment:\n%q\nwant\n%q", m.Attachments[0].Text, want)
	}
}

func TestSlackRoutesUrgentAndResolved(t *testing.T) {
	h := newHook(t)
	s := slack(h)
	ctx := context.Background()
	urgent := alert(models.SeverityUrgent)
	_ = s.Notify(ctx, Notification{Kind: Firing, Alerts: []models.Alert{urgent, alert(models.SeverityWarning)}})
	resolvedAt := fired.Add(20 * time.Minute)
	urgent.Status, urgent.ResolvedAt, urgent.PreviousValue, urgent.Value = models.StatusResolved, &resolvedAt, 93, 40
	_ = s.Notify(ctx, Notification{Kind: Resolved, Alerts: []models.Alert{urgent}})
	if h.paths[0] != "/urgent" || h.paths[1] != "/normal" {
		t.Fatalf("urgent firing goes to the urgent hook, resolutions to the normal one: %v", h.paths)
	}
	if !strings.Contains(h.bodies[0], "URGENT: 2 alerts") {
		t.Fatalf("a group's headline counts its alerts: %s", h.bodies[0])
	}
	if !strings.Contains(h.bodies[1], "Was 93.0%, now 40.0%. Lasted 20m.") {
		t.Fatalf("resolved body: %s", h.bodies[1])
	}
}

func TestSlackEscapesValuesFromMetrics(t *testing.T) {
	h := newHook(t)
	a := alert(models.SeverityWarning)
	a.Subject, a.Description = "<!channel> & co", "<https://evil.example|click>"
	_ = slack(h).Notify(context.Background(), Notification{Kind: Firing, Alerts: []models.Alert{a}})
	var m SlackMessage
	_ = json.Unmarshal([]byte(h.bodies[0]), &m)
	if strings.Contains(m.Text+m.Attachments[0].Text, "<!channel>") || strings.Contains(m.Attachments[0].Text, "<https://evil") {
		t.Fatalf("a subject or description must not become a mention or link: %q", m.Attachments[0].Text)
	}
}

func TestSlackRetries(t *testing.T) {
	ctx := context.Background()
	n := Notification{Kind: Firing, Alerts: []models.Alert{alert(models.SeverityWarning)}}

	h := newHook(t, 500, 503)
	if err := slack(h).Notify(ctx, n); err != nil || h.n.Load() != 3 {
		t.Fatalf("5xx is retried: err %v after %d calls", err, h.n.Load())
	}
	h = newHook(t, 429)
	start := time.Now()
	if err := slack(h).Notify(ctx, n); err != nil || time.Since(start) < time.Second {
		t.Fatalf("429 waits for Retry-After: err %v after %v", err, time.Since(start))
	}
	h = newHook(t, 404, 404)
	err := slack(h).Notify(ctx, n)
	if err == nil || h.n.Load() != 1 {
		t.Fatalf("a 4xx isn't retried: %v after %d calls", err, h.n.Load())
	}
	h = newHook(t, 500, 500, 500)
	if err := slack(h).Notify(ctx, n); err == nil || h.n.Load() != 3 {
		t.Fatalf("gives up after Attempts: %v", err)
	}
}

func TestSlackErrorsNeverContainTheWebhook(t *testing.T) {
	s := &Slack{Client: &http.Client{Timeout: time.Second}, Webhook: "http://127.0.0.1:1/services/T000/B000/secret-token", Attempts: 1}
	err := s.Notify(context.Background(), Notification{Kind: Firing, Alerts: []models.Alert{alert(models.SeverityWarning)}})
	if err == nil || strings.Contains(err.Error(), "secret-token") {
		t.Fatalf("the webhook URL is a credential and must not be logged: %v", err)
	}
}

type fakeSES struct {
	in  []*sesv2.SendEmailInput
	err error
}

func (f *fakeSES) SendEmail(_ context.Context, in *sesv2.SendEmailInput, _ ...func(*sesv2.Options)) (*sesv2.SendEmailOutput, error) {
	f.in = append(f.in, in)
	return &sesv2.SendEmailOutput{}, f.err
}

func TestEmailOnlyForUrgent(t *testing.T) {
	ses := &fakeSES{}
	e := &Email{API: ses, From: "alerts@example.com", To: []string{"oncall@example.com"}}
	ctx := context.Background()
	_ = e.Notify(ctx, Notification{Kind: Firing, Alerts: []models.Alert{alert(models.SeverityWarning)}})
	if len(ses.in) != 0 {
		t.Fatal("warnings stay in Slack")
	}
	if err := e.Notify(ctx, Notification{Kind: Firing, Alerts: []models.Alert{alert(models.SeverityUrgent)}}); err != nil {
		t.Fatal(err)
	}
	msg := ses.in[0].Content.Simple
	if aws.ToString(msg.Subject.Data) != "[URGENT] CPU high on api" || ses.in[0].Destination.ToAddresses[0] != "oncall@example.com" {
		t.Fatalf("subject %q", aws.ToString(msg.Subject.Data))
	}
	if !strings.Contains(aws.ToString(msg.Body.Text.Data), "93.2% (alert when > 85.0%)") {
		t.Fatalf("text body: %s", aws.ToString(msg.Body.Text.Data))
	}
	ses.err = errors.New("MessageRejected")
	if err := e.Notify(ctx, Notification{Kind: Firing, Alerts: []models.Alert{alert(models.SeverityUrgent)}}); err == nil {
		t.Fatal("an SES error is returned, so the manager retries")
	}
}

func TestEmailHTMLIsEscaped(t *testing.T) {
	a := alert(models.SeverityUrgent)
	a.Subject = "<script>alert(1)</script>"
	_, html, _, err := (&Email{}).Render(Notification{Kind: Firing, Alerts: []models.Alert{a}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(html, "<script>") || !strings.Contains(html, "&lt;script&gt;") {
		t.Fatal("values from metrics must be escaped in HTML")
	}
}

func TestRateLimited(t *testing.T) {
	h := newHook(t)
	r := &RateLimited{Next: slack(h), Limiter: rate.NewLimiter(rate.Every(50*time.Millisecond), 1)}
	n := Notification{Kind: Firing, Alerts: []models.Alert{alert(models.SeverityWarning)}}
	start := time.Now()
	for range 3 {
		if err := r.Notify(context.Background(), n); err != nil {
			t.Fatal(err)
		}
	}
	if time.Since(start) < 90*time.Millisecond || r.Name() != "slack" {
		t.Fatalf("three sends at 20/s take at least 100ms, took %v", time.Since(start))
	}
}

func TestFormatting(t *testing.T) {
	cases := []struct {
		v      float64
		unit   string
		noData bool
		want   string
	}{
		{85, "percent", false, "85.0%"}, {0.0712, "ratio", false, "7.12%"}, {12, "count", false, "12"},
		{350, "ms", false, "350 ms"}, {125, "seconds", false, "2m5s"}, {10737418240, "bytes", false, "10.0 GiB"},
		{512, "bytes", false, "512 B"}, {1536, "bytes", false, "1.5 KiB"}, {1, "status", false, "up"},
		{0, "status", false, "down"}, {2.5, "", false, "2.5"}, {3, "", false, "3"}, {0, "count", true, "no data"},
	}
	for _, c := range cases {
		if got := FormatValue(c.v, c.unit, c.noData); got != c.want {
			t.Errorf("FormatValue(%v, %q) = %q, want %q", c.v, c.unit, got, c.want)
		}
	}
	if got := FormatCondition("<", 1, "count"); got != "< 1" {
		t.Errorf("condition %q", got)
	}
	if got := FormatCondition("!=", 1, "status"); got != "up" {
		t.Errorf("status condition %q", got)
	}
	if got := FormatAge(30 * time.Second); got != "30s" {
		t.Errorf("age %q", got)
	}
	if got := FormatAge(2*time.Hour + 3*time.Minute + 20*time.Second); got != "2h3m" {
		t.Errorf("age %q", got)
	}
}
