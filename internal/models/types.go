// Package models holds the types shared by the collectors, the alert manager and the notifiers.
package models

import "time"

// Severity is how loud an alert is: warning goes to Slack, urgent also to the urgent channel and email.
type Severity string

const (
	SeverityWarning Severity = "warning"
	SeverityUrgent  Severity = "urgent"
)

// Status is where an alert is in its life.
type Status string

const (
	StatusFiring   Status = "firing"
	StatusResolved Status = "resolved"
)

// Source says which collector produced a metric.
type Source string

const (
	SourceCloudWatch  Source = "cloudwatch"
	SourceHealthCheck Source = "healthcheck"
)

// Sample is one rule's current value for one subject (a service, a queue, a URL). Missing means
// the collector got no datapoint: what that means is the rule's MissingData setting.
type Sample struct {
	Rule    string
	Subject string
	Value   float64
	Missing bool
	At      time.Time
}

// Alert is a condition that met its rule long enough to notify.
type Alert struct {
	Rule          string     `json:"rule"`
	Title         string     `json:"title"`
	Subject       string     `json:"subject"`
	Severity      Severity   `json:"severity"`
	Status        Status     `json:"status"`
	Value         float64    `json:"value"`
	NoData        bool       `json:"no_data,omitempty"`
	Threshold     float64    `json:"threshold"`
	Operator      string     `json:"operator"`
	Unit          string     `json:"unit"`
	Description   string     `json:"description"`
	Runbook       string     `json:"runbook,omitempty"`
	FiredAt       time.Time  `json:"fired_at"`
	ResolvedAt    *time.Time `json:"resolved_at,omitempty"`
	LastNotified  time.Time  `json:"last_notified"`
	NotifyCount   int        `json:"notify_count"`
	PreviousValue float64    `json:"previous_value,omitempty"`
	Once          bool       `json:"once,omitempty"`
}

// Key identifies an alert across cycles and restarts.
func (a *Alert) Key() string { return Key(a.Rule, a.Subject) }

// Key builds the identity of a rule's condition on one subject.
func Key(rule, subject string) string { return rule + "|" + subject }

// Pending is a condition that is true but hasn't lasted long enough, or failed often enough, to fire.
type Pending struct {
	Rule      string    `json:"rule"`
	Subject   string    `json:"subject"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Value     float64   `json:"value"`
	Failures  int       `json:"failures"`
}

// State is everything the manager persists between cycles and across restarts.
type State struct {
	Active  map[string]*Alert   `json:"active"`
	Pending map[string]*Pending `json:"pending"`
	Updated time.Time           `json:"updated"`
}

// NewState returns an empty state.
func NewState() *State {
	return &State{Active: map[string]*Alert{}, Pending: map[string]*Pending{}}
}
