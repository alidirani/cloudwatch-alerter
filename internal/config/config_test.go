package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alidirani/cloudwatch-alerter/internal/models"
)

func write(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

var withWebhook = env(map[string]string{"SLACK_WEBHOOK_URL": "https://hooks.slack.com/services/T0/B0/x"})

func TestExampleConfigLoads(t *testing.T) {
	cfg, err := Load("../../examples/config.yaml", withWebhook)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Region != "eu-west-1" || cfg.Interval != time.Minute || len(cfg.HealthChecks.Targets) != 2 {
		t.Fatalf("unexpected config: %+v", cfg)
	}
}

func TestEnvironmentOverridesAndSecrets(t *testing.T) {
	p := write(t, "c.yaml", "region: eu-west-1\n")
	cfg, err := Load(p, env(map[string]string{
		"SLACK_WEBHOOK_URL":        "https://hooks.slack.com/services/a",
		"SLACK_WEBHOOK_URL_URGENT": "https://hooks.slack.com/services/b",
		"AWS_REGION":               "us-west-2",
		"STATE_FILE":               "/tmp/s.json",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Region != "us-west-2" || cfg.StateFile != "/tmp/s.json" || cfg.Slack.WebhookURLUrgent != "https://hooks.slack.com/services/b" {
		t.Fatalf("env not applied: %+v", cfg)
	}
}

func TestEmptyFileUsesDefaults(t *testing.T) {
	cfg, err := Load(write(t, "c.yaml", ""), withWebhook)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Interval != time.Minute || cfg.DedupEvery != time.Hour || cfg.Server.Addr != ":8090" {
		t.Fatalf("defaults not applied: %+v", cfg)
	}
}

func TestWebhookURLsAreNeverReadFromTheFile(t *testing.T) {
	_, err := Load(write(t, "c.yaml", "slack:\n  webhook_url: https://hooks.slack.com/services/x\n"), env(nil))
	if err == nil || !strings.Contains(err.Error(), "field webhook_url not found") {
		t.Fatalf("a webhook in the file must be refused, got %v", err)
	}
}

func TestInvalidConfigs(t *testing.T) {
	cases := map[string]struct{ body, want string }{
		"no webhook":       {"", "SLACK_WEBHOOK_URL"},
		"unknown field":    {"intervall: 1m\n", "field intervall not found"},
		"short interval":   {"interval: 5s\n", "interval must be at least 10s"},
		"slow probes":      {"interval: 30s\nhealthchecks:\n  timeout: 30s\n", "shorter than interval"},
		"bad group":        {"group_by: [team]\n", `unknown field "team"`},
		"bad target":       {"healthchecks:\n  targets:\n    - {name: a, url: 'ftp://x'}\n", "absolute http(s) URL"},
		"duplicate target": {"healthchecks:\n  targets:\n    - {name: a, url: 'https://a'}\n    - {name: a, url: 'https://b'}\n", "unique name"},
		"no notifier":      {"slack: {enabled: false}\n", "enable at least one notifier"},
		"bad email":        {"email: {enabled: true, from: nobody, to: [x@example.com]}\n", "email.from"},
		"odd period":       {"cloudwatch: {period: 90s}\n", "whole number of minutes"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			getenv := withWebhook
			if name == "no webhook" {
				getenv = env(nil)
			}
			_, err := Load(write(t, "c.yaml", c.body), getenv)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want an error containing %q, got %v", c.want, err)
			}
		})
	}
}

func TestPlainHTTPWebhookIsRefused(t *testing.T) {
	_, err := Load(write(t, "c.yaml", ""), env(map[string]string{"SLACK_WEBHOOK_URL": "http://hooks.slack.com/x"}))
	if err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("want https required, got %v", err)
	}
}

func TestExampleRulesLoadWithDefaults(t *testing.T) {
	rules, err := LoadRules("../../examples/rules.yaml")
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]Rule{}
	for _, r := range rules {
		by[r.Name] = r
	}
	if r := by["endpoint_down"]; r.MinFailures != 3 || r.Unit != "status" || r.Type != models.SourceHealthCheck {
		t.Fatalf("endpoint_down: %+v", r)
	}
	if r := by["api_memory_high"]; r.Statistic != "Average" || r.MissingData != "ignore" || r.MinFailures != 1 {
		t.Fatalf("defaults not applied: %+v", r)
	}
	if r := by["jobs_dlq_not_empty"]; !r.Once {
		t.Fatal("once must be read from the file")
	}
	if r := by["api_no_running_tasks"]; r.MissingData != "breaching" {
		t.Fatal("missing_data must be read from the file")
	}
}

// The bug this prevents: an option the loader doesn't know (here a misspelling) must stop the
// service at start, not be dropped silently, leaving production on the default behaviour.
func TestMisspelledRuleOptionIsAnError(t *testing.T) {
	p := write(t, "r.yaml", `rules:
  - name: dlq
    type: cloudwatch
    namespace: AWS/SQS
    metric: ApproximateNumberOfMessagesVisible
    operator: ">"
    threshold: 0
    severity: warning
    suppress_renotify: true
`)
	_, err := LoadRules(p)
	if err == nil || !strings.Contains(err.Error(), "field suppress_renotify not found") {
		t.Fatalf("want the unknown field reported, got %v", err)
	}
}

func TestHealthcheckRulesDefaultToTwoFailures(t *testing.T) {
	p := write(t, "r.yaml", "rules:\n  - {name: down, type: healthcheck, operator: '!=', threshold: 1, severity: urgent}\n")
	rules, err := LoadRules(p)
	if err != nil {
		t.Fatal(err)
	}
	if rules[0].MinFailures != 2 || rules[0].Title != "down" {
		t.Fatalf("got %+v", rules[0])
	}
}

func TestRuleValidationReportsEveryProblem(t *testing.T) {
	err := ValidateRules([]Rule{
		{Name: "Bad-Name", Type: "prometheus", Operator: "=>", Severity: "critical", MinFailures: 1, MissingData: "ignore"},
		{Name: "a", Type: models.SourceCloudWatch, Statistic: "Median", Operator: ">", Severity: "warning", MinFailures: 1, MissingData: "zero", Unit: "furlongs", Runbook: "http://x"},
		{Name: "a", Type: models.SourceHealthCheck, Metric: "x", Operator: ">", Severity: "warning", MinFailures: 0, MissingData: "ignore"},
	})
	if err == nil {
		t.Fatal("want errors")
	}
	for _, want := range []string{"lower_snake_case", "type must be", "operator", "severity must be",
		"namespace and metric", "statistic", "missing_data", "unit", "runbook", "duplicate name",
		"take no namespace", "min_failures"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in:\n%v", want, err)
		}
	}
}

func TestRuleSubject(t *testing.T) {
	cases := []struct {
		r    Rule
		want string
	}{
		{Rule{Subject: "orders queue", Dimensions: map[string]string{"QueueName": "q"}}, "orders queue"},
		{Rule{Dimensions: map[string]string{"ServiceName": "api", "ClusterName": "prod"}}, "prod/api"},
		{Rule{Metric: "Reputation.BounceRate"}, "Reputation.BounceRate"},
	}
	for _, c := range cases {
		if got := c.r.RuleSubject(); got != c.want {
			t.Errorf("got %q, want %q", got, c.want)
		}
	}
}
