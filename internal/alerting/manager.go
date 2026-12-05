// Package alerting decides, cycle by cycle, which conditions become alerts, when to notify again,
// and when an alert resolves.
package alerting

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/alidirani/cloudwatch-alerter/internal/config"
	"github.com/alidirani/cloudwatch-alerter/internal/models"
	"github.com/alidirani/cloudwatch-alerter/internal/notifier"
)

// Store persists the manager's state between cycles and across restarts.
type Store interface {
	Load() (*models.State, error)
	Save(*models.State) error
}

// Options configure a Manager.
type Options struct {
	Rules          []config.Rule
	Store          Store
	Notifiers      []notifier.Notifier
	RenotifyEvery  time.Duration
	GroupBy        []string
	NotifyResolved bool
	Now            func() time.Time
	Log            *slog.Logger
}

// Manager owns the alert state. Process is called once per cycle by one goroutine; Snapshot may
// be called from others (the health endpoint).
type Manager struct {
	opts  Options
	rules map[string]config.Rule
	mu    sync.Mutex
	state *models.State
}

// New builds a manager and loads its state. A state that can't be read is logged and replaced
// by an empty one: the next cycle rebuilds it from the metrics.
func New(o Options) *Manager {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	m := &Manager{opts: o, rules: map[string]config.Rule{}, state: models.NewState()}
	for _, r := range o.Rules {
		m.rules[r.Name] = r
	}
	if o.Store != nil {
		st, err := o.Store.Load()
		switch {
		case err != nil:
			o.Log.Error("load state failed, starting empty", "error", err.Error())
		default:
			m.state = st
		}
	}
	m.forgetUnknownRules()
	return m
}

// forgetUnknownRules drops state for rules that no longer exist, so a deleted rule can't keep
// an alert open forever.
func (m *Manager) forgetUnknownRules() {
	for k, a := range m.state.Active {
		if _, ok := m.rules[a.Rule]; !ok {
			delete(m.state.Active, k)
		}
	}
	for k, p := range m.state.Pending {
		if _, ok := m.rules[p.Rule]; !ok {
			delete(m.state.Pending, k)
		}
	}
}

// Result is what one cycle did.
type Result struct {
	Fired, Renotified, Resolved, Pending, Active int
}

// Process applies one cycle's samples, persists the state, and sends the notifications.
func (m *Manager) Process(ctx context.Context, samples []models.Sample) Result {
	now := m.opts.Now()
	var firing, resolved []models.Alert
	var res Result

	m.mu.Lock()
	for _, s := range samples {
		r, ok := m.rules[s.Rule]
		if !ok {
			continue
		}
		key := models.Key(s.Rule, s.Subject)
		breach := Breaches(r.Operator, s.Value, r.Threshold)
		if s.Missing {
			if r.MissingData != "breaching" {
				continue // no data, no change: neither fire nor resolve on a gap
			}
			breach = true
		}
		if !breach {
			delete(m.state.Pending, key)
			if a, ok := m.state.Active[key]; ok {
				delete(m.state.Active, key)
				t := now
				a.Status, a.ResolvedAt, a.PreviousValue, a.Value = models.StatusResolved, &t, a.Value, s.Value
				res.Resolved++
				if m.opts.NotifyResolved && a.NotifyCount > 0 {
					resolved = append(resolved, *a)
				}
			}
			continue
		}
		if a, ok := m.state.Active[key]; ok {
			a.Value, a.NoData = s.Value, s.Missing
			if a.NotifyCount == 0 || (!a.Once && now.Sub(a.LastNotified) >= m.opts.RenotifyEvery) {
				a.LastNotified = now
				res.Renotified++
				firing = append(firing, *a)
			}
			continue
		}
		p, ok := m.state.Pending[key]
		if !ok {
			p = &models.Pending{Rule: r.Name, Subject: s.Subject, FirstSeen: now}
			m.state.Pending[key] = p
		}
		p.Failures++
		p.LastSeen, p.Value = now, s.Value
		if now.Sub(p.FirstSeen) < r.For || p.Failures < r.MinFailures {
			continue
		}
		delete(m.state.Pending, key)
		a := &models.Alert{
			Rule: r.Name, Title: r.Title, Subject: s.Subject, Severity: r.Severity,
			Status: models.StatusFiring, Value: s.Value, NoData: s.Missing, Threshold: r.Threshold,
			Operator: r.Operator, Unit: r.Unit, Description: r.Description, Runbook: r.Runbook,
			FiredAt: p.FirstSeen, LastNotified: now, Once: r.Once,
		}
		m.state.Active[key] = a
		res.Fired++
		firing = append(firing, *a)
	}
	m.state.Updated = now
	res.Pending, res.Active = len(m.state.Pending), len(m.state.Active)
	m.saveLocked()
	m.mu.Unlock()

	// Send outside the lock: a slow Slack must not block the health endpoint.
	delivered := m.send(ctx, firing, notifier.Firing)
	m.send(ctx, resolved, notifier.Resolved)

	// Record what was delivered. An alert no notifier took keeps NotifyCount 0, so the next cycle
	// sends it again, even a once-only alert.
	m.mu.Lock()
	for _, a := range firing {
		if cur, ok := m.state.Active[a.Key()]; ok && delivered[a.Key()] {
			cur.NotifyCount++
		}
	}
	m.saveLocked()
	m.mu.Unlock()
	return res
}

// send groups the alerts and hands each group to every notifier. It returns the keys of the
// alerts at least one notifier accepted.
func (m *Manager) send(ctx context.Context, alerts []models.Alert, kind notifier.Kind) map[string]bool {
	delivered := map[string]bool{}
	for _, group := range Group(alerts, m.opts.GroupBy) {
		n := notifier.Notification{Kind: kind, Alerts: group}
		for _, nt := range m.opts.Notifiers {
			if err := nt.Notify(ctx, n); err != nil {
				m.opts.Log.Error("notify failed", "notifier", nt.Name(), "kind", string(kind), "alerts", len(group), "error", err.Error())
				continue
			}
			for _, a := range group {
				delivered[a.Key()] = true
			}
		}
	}
	return delivered
}

func (m *Manager) saveLocked() {
	if m.opts.Store == nil {
		return
	}
	if err := m.opts.Store.Save(m.state); err != nil {
		m.opts.Log.Error("save state failed", "error", err.Error())
	}
}

// Snapshot returns copies of the active alerts, sorted, and the number of pending conditions.
func (m *Manager) Snapshot() ([]models.Alert, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]models.Alert, 0, len(m.state.Active))
	for _, a := range m.state.Active {
		out = append(out, *a)
	}
	slices.SortFunc(out, func(a, b models.Alert) int { return strings.Compare(a.Key(), b.Key()) })
	return out, len(m.state.Pending)
}

// Breaches says whether value is on the wrong side of threshold.
func Breaches(op string, value, threshold float64) bool {
	switch op {
	case ">":
		return value > threshold
	case ">=":
		return value >= threshold
	case "<":
		return value < threshold
	case "<=":
		return value <= threshold
	case "==":
		return value == threshold
	case "!=":
		return value != threshold
	}
	return false
}

// Group splits alerts that fired in the same cycle into one notification per group key, in a
// stable order. With no fields, every alert is its own group.
func Group(alerts []models.Alert, by []string) [][]models.Alert {
	if len(alerts) == 0 {
		return nil
	}
	sorted := slices.Clone(alerts)
	slices.SortFunc(sorted, func(a, b models.Alert) int { return strings.Compare(a.Key(), b.Key()) })
	if len(by) == 0 {
		out := make([][]models.Alert, 0, len(sorted))
		for _, a := range sorted {
			out = append(out, []models.Alert{a})
		}
		return out
	}
	index := map[string]int{}
	var out [][]models.Alert
	for _, a := range sorted {
		parts := make([]string, 0, len(by))
		for _, f := range by {
			switch f {
			case "severity":
				parts = append(parts, string(a.Severity))
			case "rule":
				parts = append(parts, a.Rule)
			case "subject":
				parts = append(parts, a.Subject)
			}
		}
		k := strings.Join(parts, "|")
		i, ok := index[k]
		if !ok {
			i = len(out)
			index[k] = i
			out = append(out, nil)
		}
		out[i] = append(out[i], a)
	}
	return out
}
