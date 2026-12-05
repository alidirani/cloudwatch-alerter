// Package health serves /healthz: healthy only while the monitoring loop keeps completing cycles.
package health

import (
	"encoding/json"
	"net/http"
	"sync"
	"time"
)

// Handler reports the loop's health. A loop that is stuck (a hung API call, a deadlock) stops
// calling Cycle, the endpoint turns 503, and the container's health check replaces the task. An
// alerter that is silently dead is worse than none: everyone believes they'd hear about problems.
type Handler struct {
	Interval time.Duration
	Now      func() time.Time

	mu      sync.Mutex
	started time.Time
	last    time.Time
	active  int
	pending int
	errors  int
}

// New returns a handler for a loop that runs every interval.
func New(interval time.Duration, now func() time.Time) *Handler {
	if now == nil {
		now = time.Now
	}
	return &Handler{Interval: interval, Now: now, started: now()}
}

// Cycle records a completed cycle.
func (h *Handler) Cycle(active, pending, collectErrors int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.last, h.active, h.pending, h.errors = h.Now(), active, pending, collectErrors
}

// Report is the JSON body.
type Report struct {
	Status        string `json:"status"`
	Uptime        string `json:"uptime"`
	LastCycle     string `json:"last_cycle,omitempty"`
	ActiveAlerts  int    `json:"active_alerts"`
	PendingAlerts int    `json:"pending_alerts"`
	CollectErrors int    `json:"collect_errors"`
}

// Status returns the report and whether the loop is healthy: a cycle within the last three
// intervals, or, before the first cycle, a start within the last three intervals.
func (h *Handler) Status() (Report, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.Now()
	grace := 3 * h.Interval
	r := Report{
		Uptime:        now.Sub(h.started).Round(time.Second).String(),
		ActiveAlerts:  h.active,
		PendingAlerts: h.pending,
		CollectErrors: h.errors,
	}
	var ok bool
	switch {
	case h.last.IsZero():
		ok = now.Sub(h.started) < grace
		r.Status = "starting"
	default:
		ok = now.Sub(h.last) < grace
		r.LastCycle = h.last.UTC().Format(time.RFC3339)
		r.Status = "ok"
	}
	if !ok {
		r.Status = "stalled"
	}
	return r, ok
}

// ServeHTTP answers 200 when healthy and 503 when not.
func (h *Handler) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	r, ok := h.Status()
	w.Header().Set("Content-Type", "application/json")
	if !ok {
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	_ = json.NewEncoder(w).Encode(r)
}
