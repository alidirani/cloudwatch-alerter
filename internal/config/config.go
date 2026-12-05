// Package config loads the service settings (config.yaml) and the alert rules (rules.yaml).
//
// Secrets never live in the files: the Slack webhooks come from SLACK_WEBHOOK_URL and
// SLACK_WEBHOOK_URL_URGENT, and AWS credentials from the usual SDK chain (a task role in ECS).
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"net/url"
	"os"
	"time"

	"go.yaml.in/yaml/v3"
)

// Config is config.yaml.
type Config struct {
	Region       string         `yaml:"region"`
	Interval     time.Duration  `yaml:"interval"`
	StateFile    string         `yaml:"state_file"`
	DedupEvery   time.Duration  `yaml:"renotify_every"`
	GroupBy      []string       `yaml:"group_by"`
	NotifyOnOK   bool           `yaml:"notify_resolved"`
	HealthChecks HealthChecks   `yaml:"healthchecks"`
	Slack        SlackConfig    `yaml:"slack"`
	Email        EmailConfig    `yaml:"email"`
	Server       ServerConfig   `yaml:"server"`
	CloudWatch   CloudWatchConf `yaml:"cloudwatch"`
}

// HealthChecks is the HTTP probe collector's settings.
type HealthChecks struct {
	Timeout   time.Duration `yaml:"timeout"`
	UserAgent string        `yaml:"user_agent"`
	Targets   []Target      `yaml:"targets"`
}

// Target is one URL to probe.
type Target struct {
	Name string `yaml:"name"`
	URL  string `yaml:"url"`
}

// SlackConfig holds the non-secret Slack settings; the webhook URLs come from the environment.
type SlackConfig struct {
	Enabled          bool    `yaml:"enabled"`
	RatePerSecond    float64 `yaml:"rate_per_second"`
	Footer           string  `yaml:"footer"`
	WebhookURL       string  `yaml:"-"`
	WebhookURLUrgent string  `yaml:"-"`
}

// EmailConfig sends urgent alerts through Amazon SES.
type EmailConfig struct {
	Enabled bool     `yaml:"enabled"`
	From    string   `yaml:"from"`
	To      []string `yaml:"to"`
}

// ServerConfig is the /healthz endpoint.
type ServerConfig struct {
	Addr string `yaml:"addr"`
}

// CloudWatchConf tunes the CloudWatch collector.
type CloudWatchConf struct {
	Lookback time.Duration `yaml:"lookback"`
	Period   time.Duration `yaml:"period"`
}

// Defaults are applied before the file is read, so the file only needs what differs.
func defaults() Config {
	return Config{
		Region:     "us-east-1",
		Interval:   time.Minute,
		StateFile:  "/data/alerts.json",
		DedupEvery: time.Hour,
		GroupBy:    []string{"severity"},
		NotifyOnOK: true,
		HealthChecks: HealthChecks{
			Timeout:   10 * time.Second,
			UserAgent: "cloudwatch-alerter",
		},
		Slack:      SlackConfig{Enabled: true, RatePerSecond: 1, Footer: "cloudwatch-alerter"},
		Server:     ServerConfig{Addr: ":8090"},
		CloudWatch: CloudWatchConf{Lookback: 10 * time.Minute, Period: time.Minute},
	}
}

// Load reads config.yaml, applies the environment, and validates the result.
func Load(path string, getenv func(string) string) (*Config, error) {
	cfg := defaults()
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) { // an empty file is fine: every setting has a default
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if v := getenv("AWS_REGION"); v != "" {
		cfg.Region = v
	}
	if v := getenv("STATE_FILE"); v != "" {
		cfg.StateFile = v
	}
	cfg.Slack.WebhookURL = getenv("SLACK_WEBHOOK_URL")
	cfg.Slack.WebhookURLUrgent = getenv("SLACK_WEBHOOK_URL_URGENT")
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Validate refuses a configuration that would run but not alert.
func (c *Config) Validate() error {
	var errs []error
	if c.Interval < 10*time.Second {
		errs = append(errs, errors.New("interval must be at least 10s"))
	}
	if c.DedupEvery <= 0 {
		errs = append(errs, errors.New("renotify_every must be positive"))
	}
	for _, g := range c.GroupBy {
		if g != "severity" && g != "rule" && g != "subject" {
			errs = append(errs, fmt.Errorf("group_by: unknown field %q (severity, rule or subject)", g))
		}
	}
	if c.HealthChecks.Timeout <= 0 || c.HealthChecks.Timeout >= c.Interval {
		errs = append(errs, errors.New("healthchecks.timeout must be positive and shorter than interval"))
	}
	seen := map[string]bool{}
	for i, t := range c.HealthChecks.Targets {
		if t.Name == "" || seen[t.Name] {
			errs = append(errs, fmt.Errorf("healthchecks.targets[%d]: a unique name is required", i))
		}
		seen[t.Name] = true
		if u, err := url.Parse(t.URL); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			errs = append(errs, fmt.Errorf("healthchecks.targets[%d]: url must be an absolute http(s) URL", i))
		}
	}
	if !c.Slack.Enabled && !c.Email.Enabled {
		errs = append(errs, errors.New("enable at least one notifier (slack or email)"))
	}
	if c.Slack.Enabled {
		if !isHTTPS(c.Slack.WebhookURL) {
			errs = append(errs, errors.New("slack is enabled: set SLACK_WEBHOOK_URL to an https URL"))
		}
		if c.Slack.WebhookURLUrgent != "" && !isHTTPS(c.Slack.WebhookURLUrgent) {
			errs = append(errs, errors.New("SLACK_WEBHOOK_URL_URGENT must be an https URL"))
		}
		if c.Slack.RatePerSecond <= 0 {
			errs = append(errs, errors.New("slack.rate_per_second must be positive"))
		}
	}
	if c.Email.Enabled {
		if _, err := mail.ParseAddress(c.Email.From); err != nil {
			errs = append(errs, errors.New("email.from must be an address"))
		}
		if len(c.Email.To) == 0 {
			errs = append(errs, errors.New("email.to needs at least one address"))
		}
		for _, a := range c.Email.To {
			if _, err := mail.ParseAddress(a); err != nil {
				errs = append(errs, fmt.Errorf("email.to: %q isn't an address", a))
			}
		}
	}
	if c.CloudWatch.Period < time.Minute || c.CloudWatch.Period%time.Minute != 0 {
		errs = append(errs, errors.New("cloudwatch.period must be a whole number of minutes"))
	}
	if c.CloudWatch.Lookback < 2*c.CloudWatch.Period {
		errs = append(errs, errors.New("cloudwatch.lookback must be at least two periods"))
	}
	return errors.Join(errs...)
}

func isHTTPS(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host != ""
}
