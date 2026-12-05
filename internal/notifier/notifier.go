// Package notifier delivers notifications: Slack through incoming webhooks, email through SES.
package notifier

import (
	"context"
	"fmt"
	"math"
	"strings"
	"time"

	"golang.org/x/time/rate"

	"github.com/alidirani/cloudwatch-alerter/internal/models"
)

// Kind is what a notification says about its alerts.
type Kind string

const (
	Firing   Kind = "firing"
	Resolved Kind = "resolved"
)

// Notification is one message: one alert, or several that fired together in a group.
type Notification struct {
	Kind   Kind
	Alerts []models.Alert
}

// Severity is the loudest severity in the notification.
func (n Notification) Severity() models.Severity {
	for _, a := range n.Alerts {
		if a.Severity == models.SeverityUrgent {
			return models.SeverityUrgent
		}
	}
	return models.SeverityWarning
}

// Notifier delivers notifications to one channel.
type Notifier interface {
	Name() string
	Notify(ctx context.Context, n Notification) error
}

// RateLimited wraps a notifier so it sends at most rate notifications per second (Slack allows
// about one message per second per webhook).
type RateLimited struct {
	Next    Notifier
	Limiter *rate.Limiter
}

// NewRateLimited returns n limited to perSecond notifications per second.
func NewRateLimited(n Notifier, perSecond float64) *RateLimited {
	return &RateLimited{Next: n, Limiter: rate.NewLimiter(rate.Limit(perSecond), 1)}
}

// Name is the wrapped notifier's name.
func (r *RateLimited) Name() string { return r.Next.Name() }

// Notify waits for the limiter, then sends.
func (r *RateLimited) Notify(ctx context.Context, n Notification) error {
	if err := r.Limiter.Wait(ctx); err != nil {
		return err
	}
	return r.Next.Notify(ctx, n)
}

// FormatValue renders a value in the rule's unit.
func FormatValue(v float64, unit string, noData bool) string {
	if noData {
		return "no data"
	}
	switch unit {
	case "percent":
		return fmt.Sprintf("%.1f%%", v)
	case "ratio":
		return fmt.Sprintf("%.2f%%", v*100)
	case "count":
		return fmt.Sprintf("%.0f", v)
	case "ms":
		return fmt.Sprintf("%.0f ms", v)
	case "seconds":
		return (time.Duration(v * float64(time.Second))).Round(time.Second).String()
	case "bytes":
		return formatBytes(v)
	case "status":
		if v >= 1 {
			return "up"
		}
		return "down"
	}
	s := fmt.Sprintf("%.2f", v)
	return strings.TrimSuffix(strings.TrimRight(s, "0"), ".")
}

// FormatCondition renders the rule's condition, e.g. "> 85.0%".
func FormatCondition(op string, threshold float64, unit string) string {
	if unit == "status" {
		return "up"
	}
	return op + " " + FormatValue(threshold, unit, false)
}

func formatBytes(v float64) string {
	const unit = 1024.0
	if math.Abs(v) < unit {
		return fmt.Sprintf("%.0f B", v)
	}
	exp := 0
	for n := math.Abs(v) / unit; n >= unit && exp < 4; n /= unit {
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", v/math.Pow(unit, float64(exp+1)), "KMGTP"[exp])
}

// FormatAge renders how long an alert has been firing, e.g. "1h5m".
func FormatAge(d time.Duration) string {
	if d < time.Minute {
		return d.Round(time.Second).String()
	}
	return strings.TrimSuffix(d.Round(time.Minute).String(), "0s")
}
