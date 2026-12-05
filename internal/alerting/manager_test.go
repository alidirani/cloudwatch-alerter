package alerting

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/alidirani/cloudwatch-alerter/internal/config"
	"github.com/alidirani/cloudwatch-alerter/internal/models"
	"github.com/alidirani/cloudwatch-alerter/internal/notifier"
	"github.com/alidirani/cloudwatch-alerter/internal/state"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }
func newClock() *clock                   { return &clock{t: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)} }

type recorder struct {
	sent []notifier.Notification
	fail int // fail this many notifications first
}

func (r *recorder) Name() string { return "recorder" }
func (r *recorder) Notify(_ context.Context, n notifier.Notification) error {
	if r.fail > 0 {
		r.fail--
		return errors.New("slack down")
	}
	r.sent = append(r.sent, n)
	return nil
}

func (r *recorder) kinds() []string {
	var out []string
	for _, n := range r.sent {
		for _, a := range n.Alerts {
			out = append(out, string(n.Kind)+":"+a.Rule+":"+a.Subject)
		}
	}
	return out
}

func cpuRule() config.Rule {
	return config.Rule{Name: "cpu_high", Title: "CPU high", Type: models.SourceCloudWatch, Operator: ">", Threshold: 80,
		For: 3 * time.Minute, MinFailures: 1, MissingData: "ignore", Severity: models.SeverityUrgent, Unit: "percent"}
}

func newManager(c *clock, r *recorder, store Store, rules ...config.Rule) *Manager {
	return New(Options{Rules: rules, Store: store, Notifiers: []notifier.Notifier{r}, RenotifyEvery: time.Hour,
		GroupBy: []string{"severity"}, NotifyResolved: true, Now: c.now})
}

func cpu(v float64) []models.Sample {
	return []models.Sample{{Rule: "cpu_high", Subject: "api", Value: v}}
}

func equal(t *testing.T, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestFiresOnlyAfterTheConditionHeldForItsDuration(t *testing.T) {
	c, r := newClock(), &recorder{}
	m := newManager(c, r, nil, cpuRule())
	ctx := context.Background()
	for range 3 { // minutes 0, 1, 2: pending
		if res := m.Process(ctx, cpu(95)); res.Fired != 0 || res.Pending != 1 {
			t.Fatalf("fired too early at %v: %+v", c.t, res)
		}
		c.advance(time.Minute)
	}
	res := m.Process(ctx, cpu(95)) // minute 3
	if res.Fired != 1 {
		t.Fatalf("want it to fire after 3m: %+v", res)
	}
	equal(t, r.kinds(), []string{"firing:cpu_high:api"})
	active, _ := m.Snapshot()
	if !active[0].FiredAt.Equal(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)) || active[0].NotifyCount != 1 {
		t.Fatalf("an alert's start is when the condition began: %+v", active[0])
	}
}

func TestATransientBreachNeverFires(t *testing.T) {
	c, r := newClock(), &recorder{}
	m := newManager(c, r, nil, cpuRule())
	ctx := context.Background()
	m.Process(ctx, cpu(95))
	c.advance(2 * time.Minute)
	m.Process(ctx, cpu(40)) // back to normal: pending is dropped
	c.advance(2 * time.Minute)
	if res := m.Process(ctx, cpu(95)); res.Fired != 0 {
		t.Fatal("the duration must restart after the condition cleared")
	}
	if len(r.sent) != 0 {
		t.Fatalf("nothing should have been sent: %v", r.kinds())
	}
}

func TestMinFailuresCountsConsecutiveBreaches(t *testing.T) {
	c, r := newClock(), &recorder{}
	rule := config.Rule{Name: "down", Title: "Down", Type: models.SourceHealthCheck, Operator: "!=", Threshold: 1,
		MinFailures: 3, MissingData: "ignore", Severity: models.SeverityUrgent, Unit: "status"}
	m := newManager(c, r, nil, rule)
	probe := func(v float64) Result {
		return m.Process(context.Background(), []models.Sample{{Rule: "down", Subject: "web", Value: v}})
	}
	probe(0)
	probe(0)
	if probe(1).Fired != 0 || probe(0).Fired != 0 || probe(0).Fired != 0 {
		t.Fatal("a success in between must reset the count")
	}
	if probe(0).Fired != 1 {
		t.Fatal("want it to fire on the third failure in a row")
	}
}

func TestRenotifiesOnlyAfterTheInterval(t *testing.T) {
	c, r := newClock(), &recorder{}
	rule := cpuRule()
	rule.For = 0
	m := newManager(c, r, nil, rule)
	ctx := context.Background()
	m.Process(ctx, cpu(95))
	for range 59 {
		c.advance(time.Minute)
		m.Process(ctx, cpu(96))
	}
	if len(r.sent) != 1 {
		t.Fatalf("no repeat within the hour: %v", r.kinds())
	}
	c.advance(time.Minute)
	m.Process(ctx, cpu(97))
	equal(t, r.kinds(), []string{"firing:cpu_high:api", "firing:cpu_high:api"})
	if r.sent[1].Alerts[0].Value != 97 {
		t.Fatal("a repeat carries the current value")
	}
}

func TestOnceAlertsDontRepeat(t *testing.T) {
	c, r := newClock(), &recorder{}
	rule := cpuRule()
	rule.For, rule.Once = 0, true
	m := newManager(c, r, nil, rule)
	ctx := context.Background()
	m.Process(ctx, cpu(95))
	c.advance(5 * time.Hour)
	m.Process(ctx, cpu(95))
	equal(t, r.kinds(), []string{"firing:cpu_high:api"})
}

func TestResolveNotifiesWithThePreviousValue(t *testing.T) {
	c, r := newClock(), &recorder{}
	rule := cpuRule()
	rule.For = 0
	m := newManager(c, r, nil, rule)
	ctx := context.Background()
	m.Process(ctx, cpu(95))
	c.advance(10 * time.Minute)
	if res := m.Process(ctx, cpu(30)); res.Resolved != 1 || res.Active != 0 {
		t.Fatalf("want resolved: %+v", res)
	}
	equal(t, r.kinds(), []string{"firing:cpu_high:api", "resolved:cpu_high:api"})
	a := r.sent[1].Alerts[0]
	if a.PreviousValue != 95 || a.Value != 30 || a.ResolvedAt.Sub(a.FiredAt) != 10*time.Minute {
		t.Fatalf("resolved alert: %+v", a)
	}
}

func TestAnUndeliveredAlertIsRetriedNextCycleEvenIfOnce(t *testing.T) {
	c, r := newClock(), &recorder{fail: 1}
	rule := cpuRule()
	rule.For, rule.Once = 0, true
	m := newManager(c, r, nil, rule)
	ctx := context.Background()
	m.Process(ctx, cpu(95)) // Slack down: not delivered
	if len(r.sent) != 0 {
		t.Fatal("setup: first send should fail")
	}
	c.advance(time.Minute)
	m.Process(ctx, cpu(95))
	equal(t, r.kinds(), []string{"firing:cpu_high:api"})
	c.advance(time.Minute)
	m.Process(ctx, cpu(95))
	if len(r.sent) != 1 {
		t.Fatal("once delivered, a once-only alert stays quiet")
	}
}

func TestAnAlertNobodyHeardAboutResolvesQuietly(t *testing.T) {
	c, r := newClock(), &recorder{fail: 100}
	rule := cpuRule()
	rule.For = 0
	m := newManager(c, r, nil, rule)
	m.Process(context.Background(), cpu(95))
	r.fail = 0
	m.Process(context.Background(), cpu(10))
	if len(r.sent) != 0 {
		t.Fatalf("no 'resolved' for an alert that was never delivered: %v", r.kinds())
	}
}

func TestARestartDoesNotRepeatActiveAlerts(t *testing.T) {
	c, r := newClock(), &recorder{}
	store := &state.File{Path: filepath.Join(t.TempDir(), "alerts.json")}
	rule := cpuRule()
	rule.For = 0
	ctx := context.Background()
	newManager(c, r, store, rule).Process(ctx, cpu(95))

	c.advance(5 * time.Minute) // a deploy restarts the service
	m2 := newManager(c, r, store, rule)
	m2.Process(ctx, cpu(95))
	if len(r.sent) != 1 {
		t.Fatalf("a restart must not re-send every active alert: %v", r.kinds())
	}
	c.advance(time.Hour)
	m2.Process(ctx, cpu(95))
	if len(r.sent) != 2 {
		t.Fatal("the hourly repeat still works after a restart")
	}
}

func TestStateOfADeletedRuleIsDropped(t *testing.T) {
	c, r := newClock(), &recorder{}
	store := &state.File{Path: filepath.Join(t.TempDir(), "alerts.json")}
	rule := cpuRule()
	rule.For = 0
	newManager(c, r, store, rule).Process(context.Background(), cpu(95))
	other := cpuRule()
	other.Name = "memory_high"
	m := newManager(c, r, store, other)
	if active, _ := m.Snapshot(); len(active) != 0 {
		t.Fatalf("an alert of a deleted rule must not stay open: %+v", active)
	}
}

func TestMissingData(t *testing.T) {
	c, r := newClock(), &recorder{}
	ignore := cpuRule()
	ignore.For = 0
	breach := config.Rule{Name: "no_tasks", Title: "No tasks", Type: models.SourceCloudWatch, Operator: "<", Threshold: 1,
		MinFailures: 1, MissingData: "breaching", Severity: models.SeverityUrgent, Unit: "count"}
	m := newManager(c, r, nil, ignore, breach)
	ctx := context.Background()
	m.Process(ctx, cpu(95))
	res := m.Process(ctx, []models.Sample{
		{Rule: "cpu_high", Subject: "api", Missing: true},
		{Rule: "no_tasks", Subject: "api", Missing: true},
	})
	if res.Resolved != 0 || res.Fired != 1 || res.Active != 2 {
		t.Fatalf("a gap must not resolve an ignore rule, and must fire a breaching one: %+v", res)
	}
	last := r.sent[len(r.sent)-1].Alerts[0]
	if last.Rule != "no_tasks" || !last.NoData {
		t.Fatalf("the breaching alert says no data: %+v", last)
	}
}

func TestAlertsFiringTogetherAreGrouped(t *testing.T) {
	c, r := newClock(), &recorder{}
	rule := cpuRule()
	rule.For = 0
	warn := rule
	warn.Name, warn.Severity, warn.Threshold = "cpu_warm", models.SeverityWarning, 60
	m := newManager(c, r, nil, rule, warn)
	m.Process(context.Background(), []models.Sample{
		{Rule: "cpu_high", Subject: "api", Value: 95},
		{Rule: "cpu_high", Subject: "web", Value: 99},
		{Rule: "cpu_warm", Subject: "worker", Value: 70},
	})
	if len(r.sent) != 2 || len(r.sent[0].Alerts)+len(r.sent[1].Alerts) != 3 {
		t.Fatalf("want one message per severity: %v", r.kinds())
	}
}

func TestUnknownRuleSamplesAreIgnored(t *testing.T) {
	c, r := newClock(), &recorder{}
	m := newManager(c, r, nil, cpuRule())
	if res := m.Process(context.Background(), []models.Sample{{Rule: "nope", Subject: "x", Value: 1}}); res.Pending != 0 {
		t.Fatal("a sample for an unknown rule must do nothing")
	}
}

func TestBreaches(t *testing.T) {
	cases := []struct {
		op   string
		v, t float64
		want bool
	}{
		{">", 2, 1, true}, {">", 1, 1, false}, {">=", 1, 1, true}, {"<", 0, 1, true}, {"<", 1, 1, false},
		{"<=", 1, 1, true}, {"==", 1, 1, true}, {"!=", 0, 1, true}, {"!=", 1, 1, false}, {"~", 5, 1, false},
	}
	for _, c := range cases {
		if got := Breaches(c.op, c.v, c.t); got != c.want {
			t.Errorf("%v %s %v: got %v", c.v, c.op, c.t, got)
		}
	}
}

func TestGroupWithoutFieldsSendsEachAlertAlone(t *testing.T) {
	alerts := []models.Alert{{Rule: "b", Subject: "x"}, {Rule: "a", Subject: "y"}}
	groups := Group(alerts, nil)
	if len(groups) != 2 || groups[0][0].Rule != "a" {
		t.Fatalf("want two single, sorted groups: %+v", groups)
	}
	if Group(nil, []string{"severity"}) != nil {
		t.Fatal("no alerts, no groups")
	}
}
