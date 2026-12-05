package collector

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/alidirani/cloudwatch-alerter/internal/config"
	"github.com/alidirani/cloudwatch-alerter/internal/models"
)

// HealthCheck probes each target once per cycle with a GET, and gives every healthcheck rule a
// sample per target it covers: 1 when the target answered 2xx, 0 otherwise. A redirect counts as
// a failure: a health endpoint that redirects (to a login page, say) isn't healthy.
type HealthCheck struct {
	Client    *http.Client
	Targets   []config.Target
	Rules     []config.Rule
	UserAgent string
	Log       *slog.Logger
}

// NewHTTPClient returns the client the probes use: a timeout, and no redirects followed.
func NewHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Collect probes the targets concurrently and returns the samples. It never fails as a whole: an
// unreachable target is a 0, which is what the rules are for.
func (h *HealthCheck) Collect(ctx context.Context, now time.Time) ([]models.Sample, error) {
	up := make(map[string]bool, len(h.Targets))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, t := range h.Targets {
		wg.Add(1)
		go func(t config.Target) {
			defer wg.Done()
			ok := h.probe(ctx, t)
			mu.Lock()
			up[t.Name] = ok
			mu.Unlock()
		}(t)
	}
	wg.Wait()

	var samples []models.Sample
	for _, r := range h.Rules {
		if r.Type != models.SourceHealthCheck {
			continue
		}
		for _, t := range h.Targets {
			if len(r.Targets) > 0 && !slices.Contains(r.Targets, t.Name) {
				continue
			}
			v := 0.0
			if up[t.Name] {
				v = 1
			}
			samples = append(samples, models.Sample{Rule: r.Name, Subject: t.Name, Value: v, At: now})
		}
	}
	return samples, nil
}

func (h *HealthCheck) probe(ctx context.Context, t config.Target) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.URL, nil)
	if err != nil {
		h.logf("probe request", t, err, 0)
		return false
	}
	req.Header.Set("User-Agent", h.UserAgent)
	start := time.Now()
	resp, err := h.Client.Do(req)
	if err != nil {
		h.logf("probe failed", t, err, 0)
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10)) // drain a little, so the connection is reused
	ok := resp.StatusCode >= 200 && resp.StatusCode < 300
	if !ok {
		h.logf("probe unhealthy", t, errors.New(resp.Status), time.Since(start))
	}
	return ok
}

func (h *HealthCheck) logf(msg string, t config.Target, err error, took time.Duration) {
	if h.Log == nil {
		return
	}
	h.Log.Warn(msg, "target", t.Name, "error", err.Error(), "took_ms", took.Milliseconds())
}
