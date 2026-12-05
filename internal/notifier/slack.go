package notifier

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"strconv"
	"strings"
	"time"

	"github.com/alidirani/cloudwatch-alerter/internal/models"
)

// Slack posts to incoming webhooks. Urgent notifications go to the urgent webhook when one is
// set. Retries cover 429 (honouring Retry-After) and 5xx; any other answer fails at once.
type Slack struct {
	Client     *http.Client
	Webhook    string
	WebhookUrg string
	Footer     string
	Attempts   int
	Backoff    time.Duration
	Now        func() time.Time
}

// Name is "slack".
func (s *Slack) Name() string { return "slack" }

// SlackMessage is the webhook payload.
type SlackMessage struct {
	Text        string            `json:"text"`
	Attachments []SlackAttachment `json:"attachments"`
}

// SlackAttachment is the coloured block that carries the details.
type SlackAttachment struct {
	Color  string `json:"color"`
	Text   string `json:"text"`
	Footer string `json:"footer,omitempty"`
}

// Notify builds the message and posts it.
func (s *Slack) Notify(ctx context.Context, n Notification) error {
	msg := s.Message(n)
	body, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	webhook := s.Webhook
	if n.Kind == Firing && n.Severity() == models.SeverityUrgent && s.WebhookUrg != "" {
		webhook = s.WebhookUrg
	}
	return s.post(ctx, webhook, body)
}

// Message renders a notification as a Slack message: a one-line summary (what shows in the
// phone notification) and a coloured attachment with the details.
func (s *Slack) Message(n Notification) SlackMessage {
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	var b strings.Builder
	color := "#FFA500"
	var summary string
	switch {
	case n.Kind == Resolved:
		color = "#2EB67D"
		summary = ":white_check_mark: Resolved: " + headline(n)
	case n.Severity() == models.SeverityUrgent:
		color = "#E01E5A"
		summary = ":rotating_light: URGENT: " + headline(n)
	default:
		summary = ":warning: Warning: " + headline(n)
	}
	for i, a := range n.Alerts {
		if i > 0 {
			b.WriteString("\n\n")
		}
		fmt.Fprintf(&b, "*%s* on `%s`\n", esc(a.Title), esc(a.Subject))
		if n.Kind == Resolved {
			fmt.Fprintf(&b, "Was %s, now %s. Lasted %s.", FormatValue(a.PreviousValue, a.Unit, false),
				FormatValue(a.Value, a.Unit, false), FormatAge(a.ResolvedAt.Sub(a.FiredAt)))
			continue
		}
		fmt.Fprintf(&b, "Value %s (alert when %s), for %s.", FormatValue(a.Value, a.Unit, a.NoData),
			FormatCondition(a.Operator, a.Threshold, a.Unit), FormatAge(now().Sub(a.FiredAt)))
		if a.Description != "" {
			b.WriteString("\n" + esc(a.Description))
		}
		if a.Runbook != "" {
			fmt.Fprintf(&b, "\n<%s|Runbook>", a.Runbook)
		}
	}
	return SlackMessage{
		Text:        summary,
		Attachments: []SlackAttachment{{Color: color, Text: b.String(), Footer: s.Footer}},
	}
}

func headline(n Notification) string {
	if len(n.Alerts) == 1 {
		return esc(n.Alerts[0].Title) + " on " + esc(n.Alerts[0].Subject)
	}
	return strconv.Itoa(len(n.Alerts)) + " alerts"
}

// esc escapes the three characters Slack's mrkdwn treats as control characters, so a metric
// subject or description can't inject links or mentions.
func esc(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

func (s *Slack) post(ctx context.Context, webhook string, body []byte) error {
	attempts := max(s.Attempts, 1)
	backoff := s.Backoff
	var last error
	for i := 1; i <= attempts; i++ {
		wait, err := s.postOnce(ctx, webhook, body)
		if err == nil {
			return nil
		}
		last = err
		if wait < 0 || i == attempts {
			break // not retryable, or out of attempts
		}
		if wait == 0 {
			wait = backoff
			backoff *= 2
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
	return last
}

// postOnce returns how long to wait before a retry: 0 for the default backoff, -1 for "don't".
// Errors never include the URL: a webhook URL is a credential.
func (s *Slack) postOnce(ctx context.Context, webhook string, body []byte) (time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, webhook, bytes.NewReader(body))
	if err != nil {
		return -1, errors.New("slack: bad webhook URL")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.Client.Do(req)
	if err != nil {
		var ue *neturl.Error
		if errors.As(err, &ue) {
			err = ue.Err // *url.Error carries the URL: drop it
		}
		return 0, fmt.Errorf("slack: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	switch {
	case resp.StatusCode == http.StatusOK:
		return 0, nil
	case resp.StatusCode == http.StatusTooManyRequests:
		wait := time.Second
		if secs, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && secs > 0 {
			wait = min(time.Duration(secs)*time.Second, 30*time.Second)
		}
		return wait, fmt.Errorf("slack: rate limited (429)")
	case resp.StatusCode >= 500:
		return 0, fmt.Errorf("slack: %s", resp.Status)
	default:
		return -1, fmt.Errorf("slack: %s", resp.Status)
	}
}
