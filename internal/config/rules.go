package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/alidirani/cloudwatch-alerter/internal/models"
	"go.yaml.in/yaml/v3"
)

// Rule is one entry of rules.yaml.
type Rule struct {
	Name        string            `yaml:"name"`
	Title       string            `yaml:"title"`
	Type        models.Source     `yaml:"type"`
	Namespace   string            `yaml:"namespace"`
	Metric      string            `yaml:"metric"`
	Statistic   string            `yaml:"statistic"`
	Dimensions  map[string]string `yaml:"dimensions"`
	Subject     string            `yaml:"subject"`
	Targets     []string          `yaml:"targets"`
	Operator    string            `yaml:"operator"`
	Threshold   float64           `yaml:"threshold"`
	For         time.Duration     `yaml:"for"`
	MinFailures int               `yaml:"min_failures"`
	MissingData string            `yaml:"missing_data"`
	Severity    models.Severity   `yaml:"severity"`
	Unit        string            `yaml:"unit"`
	Description string            `yaml:"description"`
	Runbook     string            `yaml:"runbook"`
	Once        bool              `yaml:"once"`
}

type rulesFile struct {
	Rules []Rule `yaml:"rules"`
}

var (
	ruleName   = regexp.MustCompile(`^[a-z0-9][a-z0-9_]*$`)
	statistics = regexp.MustCompile(`^(Average|Sum|Minimum|Maximum|SampleCount|p\d{1,2}(\.\d+)?)$`)
	units      = map[string]bool{"": true, "percent": true, "bytes": true, "count": true, "ms": true, "seconds": true, "ratio": true, "status": true}
	operators  = map[string]bool{">": true, ">=": true, "<": true, "<=": true, "==": true, "!=": true}
)

// LoadRules reads rules.yaml. Unknown fields are errors: a misspelled option must stop the
// service at start, not silently fall back to a default in production.
func LoadRules(path string) ([]Rule, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read rules: %w", err)
	}
	var f rulesFile
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("parse rules %s: %w", path, err)
	}
	for i := range f.Rules {
		f.Rules[i].applyDefaults()
	}
	if err := ValidateRules(f.Rules); err != nil {
		return nil, err
	}
	return f.Rules, nil
}

func (r *Rule) applyDefaults() {
	if r.Title == "" {
		r.Title = strings.ReplaceAll(r.Name, "_", " ")
	}
	if r.Statistic == "" {
		r.Statistic = "Average"
	}
	if r.MissingData == "" {
		r.MissingData = "ignore"
	}
	if r.MinFailures == 0 {
		r.MinFailures = 1
		if r.Type == models.SourceHealthCheck {
			r.MinFailures = 2 // one failed probe is usually the network, not the service
		}
	}
	if r.Type == models.SourceHealthCheck && r.Unit == "" {
		r.Unit = "status"
	}
}

// ValidateRules checks every rule and reports every problem at once.
func ValidateRules(rules []Rule) error {
	var errs []error
	seen := map[string]bool{}
	if len(rules) == 0 {
		return errors.New("rules: no rules")
	}
	for i, r := range rules {
		at := fmt.Sprintf("rules[%d] %s", i, r.Name)
		if !ruleName.MatchString(r.Name) {
			errs = append(errs, fmt.Errorf("%s: name must be lower_snake_case", at))
		}
		if seen[r.Name] {
			errs = append(errs, fmt.Errorf("%s: duplicate name", at))
		}
		seen[r.Name] = true
		switch r.Type {
		case models.SourceCloudWatch:
			if r.Namespace == "" || r.Metric == "" {
				errs = append(errs, fmt.Errorf("%s: cloudwatch rules need namespace and metric", at))
			}
			if !statistics.MatchString(r.Statistic) {
				errs = append(errs, fmt.Errorf("%s: statistic %q isn't Average, Sum, Minimum, Maximum, SampleCount or pNN", at, r.Statistic))
			}
			if len(r.Targets) > 0 {
				errs = append(errs, fmt.Errorf("%s: targets is for healthcheck rules", at))
			}
		case models.SourceHealthCheck:
			if r.Namespace != "" || r.Metric != "" || len(r.Dimensions) > 0 {
				errs = append(errs, fmt.Errorf("%s: healthcheck rules take no namespace, metric or dimensions", at))
			}
		default:
			errs = append(errs, fmt.Errorf("%s: type must be cloudwatch or healthcheck", at))
		}
		if !operators[r.Operator] {
			errs = append(errs, fmt.Errorf("%s: operator %q isn't one of > >= < <= == !=", at, r.Operator))
		}
		if r.For < 0 {
			errs = append(errs, fmt.Errorf("%s: for can't be negative", at))
		}
		if r.MinFailures < 1 {
			errs = append(errs, fmt.Errorf("%s: min_failures must be at least 1", at))
		}
		if r.MissingData != "ignore" && r.MissingData != "breaching" {
			errs = append(errs, fmt.Errorf("%s: missing_data must be ignore or breaching", at))
		}
		if r.Severity != models.SeverityWarning && r.Severity != models.SeverityUrgent {
			errs = append(errs, fmt.Errorf("%s: severity must be warning or urgent", at))
		}
		if !units[r.Unit] {
			errs = append(errs, fmt.Errorf("%s: unit %q isn't percent, bytes, count, ms, seconds, ratio or status", at, r.Unit))
		}
		if r.Runbook != "" && !isHTTPS(r.Runbook) {
			errs = append(errs, fmt.Errorf("%s: runbook must be an https URL", at))
		}
	}
	return errors.Join(errs...)
}

// RuleSubject is the name an alert of this CloudWatch rule shows: Subject if set, else the
// dimension values joined, else the metric.
func (r *Rule) RuleSubject() string {
	if r.Subject != "" {
		return r.Subject
	}
	if len(r.Dimensions) == 0 {
		return r.Metric
	}
	keys := make([]string, 0, len(r.Dimensions))
	for k := range r.Dimensions {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	vals := make([]string, 0, len(keys))
	for _, k := range keys {
		vals = append(vals, r.Dimensions[k])
	}
	return strings.Join(vals, "/")
}
