# cloudwatch-alerter

[![ci](https://github.com/alidirani/cloudwatch-alerter/actions/workflows/ci.yml/badge.svg)](https://github.com/alidirani/cloudwatch-alerter/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A small Go service that watches CloudWatch metrics and HTTP endpoints, and tells Slack (and, for
urgent problems, email) when something stays wrong. Alert rules are one YAML file, reviewed like
code.

It's for teams on AWS who want useful alerts without running Prometheus or paying per-alarm
pricing, and who want the rules in Git.

I first wrote it for a production platform on ECS. This is a generic rewrite: same design, fixes
for the problems that only showed up in production, and tests.

## What a message looks like

```
🚨 URGENT: API CPU high on prod/api
API CPU high on `prod/api`
Value 93.2% (alert when > 85.0%), for 7m.
Sustained CPU on the API service. Check the deploy and the autoscaling ceiling.
Runbook
```

…and, when it clears:

```
✅ Resolved: API CPU high on prod/api
Was 93.2%, now 41.0%. Lasted 23m.
```

## How it works

```mermaid
flowchart LR
    cw[(CloudWatch)] -- one GetMetricData call<br/>per 500 rules --> col[collect]
    http[HTTP endpoints] -- GET, no redirects --> col
    col --> mgr[alert manager<br/>for, min_failures,<br/>repeat, resolve]
    mgr <--> st[(state file)]
    mgr -- grouped, rate-limited --> slack[Slack]
    mgr -- urgent only --> ses[SES email]
    hz[/healthz/] -. 503 if the loop stalls .- mgr
```

Every minute (`interval`), the service:
1. **Collects.** One `GetMetricData` call fetches every CloudWatch rule's latest value (batched, 500 a call), and each HTTP target is probed once.
2. **Decides.** A condition must stay true for its rule's `for` and be seen `min_failures` times in a row before it fires. A condition that clears before then never notifies.
3. **Notifies.** Alerts that fire in the same cycle are grouped into one message per severity, so a broken deploy is one message, not twelve. A firing alert repeats every `renotify_every` (an hour by default), or never with `once: true` (a dead-letter queue: tell me once, then when it's empty). When it clears, a "resolved" message follows.
4. **Persists** its state to a file, so a restart or deploy doesn't page everyone again.

## Rules

```yaml
rules:
  - name: api_cpu_high
    title: API CPU high
    type: cloudwatch
    namespace: AWS/ECS
    metric: CPUUtilization
    dimensions: { ClusterName: prod, ServiceName: api }
    operator: ">"
    threshold: 85
    for: 5m                 # it must stay true this long
    severity: urgent        # urgent: urgent Slack channel + email; warning: Slack
    unit: percent           # how values are shown: percent, bytes, count, ms, seconds, ratio, status
    runbook: https://wiki.example.com/runbooks/api-cpu

  - name: jobs_dlq_not_empty
    type: cloudwatch
    namespace: AWS/SQS
    metric: ApproximateNumberOfMessagesVisible
    statistic: Maximum      # Average, Sum, Minimum, Maximum, SampleCount, p99 …
    dimensions: { QueueName: jobs-dlq }
    operator: ">"
    threshold: 0
    severity: warning
    once: true              # no hourly repeats

  - name: endpoint_down
    type: healthcheck       # every target in config.yaml, or `targets: [web]`
    operator: "!="
    threshold: 1            # 1 = answered 2xx, 0 = anything else
    min_failures: 3         # three failed probes in a row
    severity: urgent
```

[`examples/rules.yaml`](examples/rules.yaml) has ten realistic rules: ECS CPU, memory and running
tasks, ALB 5xx and p99 latency, RDS storage, SQS backlog and dead letters, SES bounce rate, and
endpoint probes.

`missing_data: breaching` treats "no datapoint" as a breach. Use it for metrics that stop when
things break, such as a service's running-task count. The default, `ignore`, leaves the alert as
it is during a gap, so a CloudWatch hiccup neither fires nor resolves anything.

## Design choices that came from production

| Problem in the first version | What this version does |
| --- | --- |
| Rule options with a typo, or that the loader didn't know, were dropped silently, so production ran on defaults (a "notify once" dead-letter-queue alert repeated every hour) | Strict YAML: an unknown field stops the service at start, with the field's name. A test pins it |
| Every deploy re-sent every active alert, because when each alert was last sent was kept only in memory | When an alert was last sent is persisted with it: a restart sends nothing new |
| An alert lost when Slack was down was never retried | An alert no notifier accepted is sent again the next cycle, even a once-only one. One nobody heard about resolves quietly |
| The health endpoint said "healthy" even when the loop had hung | `/healthz` turns 503 when no cycle completed in three intervals, so the container is replaced. An alerter that's silently dead is worse than none |
| One CloudWatch API call per rule per minute | One `GetMetricData` call per 500 rules. 50 rules is 43,200 calls a month instead of 2.2 million |
| A CloudWatch error looked like "no data" and could resolve alerts | A failed call yields no samples: state stays as it was |
| Hard-coded service names in the formatter | Each rule carries its own `title`, `unit`, `description` and `runbook` |

## Security

- **No secrets in files.** The Slack webhooks come from `SLACK_WEBHOOK_URL` and `SLACK_WEBHOOK_URL_URGENT` (from Secrets Manager in ECS). AWS access comes from the task role. A `webhook_url` in the config file is refused.
- **Webhook URLs never reach the logs.** They're credentials, so errors are stripped of them, and a test checks it.
- **Least privilege.** [`examples/iam-policy.json`](examples/iam-policy.json) allows `cloudwatch:GetMetricData` and `ses:SendEmail` from one address, nothing else.
- **Untrusted text is escaped.** Values that come from metrics (subjects, descriptions) are escaped for Slack's markup and for HTML email, so they can't become `@channel`, links or script.
- **Hardened image.** Distroless static, non-root, about 30 MB, base images pinned by digest. CI scans it with Trivy.

## Run it

```bash
export SLACK_WEBHOOK_URL=https://hooks.slack.com/services/…
go run ./cmd/alerter -config examples/config.yaml -rules examples/rules.yaml -check   # validate
go run ./cmd/alerter -config examples/config.yaml -rules examples/rules.yaml
```

On ECS, run one task: alert state belongs to one process. Mount `config.yaml` and `rules.yaml` at
`/etc/alerter/`, give the task role the IAM policy above, and put `state_file` on a volume (EFS).
On ephemeral storage, a restart forgets which alerts were already sent, and they're sent once more.
The image's own health check runs `/alerter -healthcheck http://127.0.0.1:8090/healthz`, because
distroless has no curl.

## Tests and CI

46 tests (56 with subtests), all offline: AWS is faked behind two one-method interfaces, Slack and
the probes run against local HTTP servers, and the clock is injected. They cover:
- the alert lifecycle: duration, consecutive failures, repeats, once-only alerts, resolution, retry after a failed delivery, restart, deleted rules, missing data, grouping;
- batching and paging of `GetMetricData`;
- probes: 2xx, 5xx, redirect, timeout, connection refused;
- Slack routing, retries (429 with `Retry-After`, 5xx, no retry on 4xx), and escaping;
- SES: urgent only, HTML escaping;
- config and rule validation;
- atomic state writes;
- the health endpoint.

Coverage is 91–97% on the alerting, collector, config, health and notifier packages.

CI runs gofmt, `go vet`, staticcheck, tests with the race detector, govulncheck, and `-check` on
the examples. It then builds the image, scans it with Trivy, and smoke-tests it: the container must
start, complete a cycle without AWS credentials, and answer `/healthz`. Actions and images are
pinned, and Dependabot keeps them current.

## License

MIT. Built by [Ali Dirani](https://github.com/alidirani), DevOps / Platform Engineer. I build
monitoring and alerting that people trust enough to leave on.
