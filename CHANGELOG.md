# Changelog

## v0.1.0 — 2026-12-05

First release.

- CloudWatch collector: every rule in one batched, paginated `GetMetricData` call per cycle (500 rules per call); a failed call yields no samples, so state is left as it was.
- HTTP probes: concurrent, no redirects followed, a configurable User-Agent.
- Alert manager: `for` duration, `min_failures` in a row, repeat interval, once-only alerts, resolution messages, `missing_data: ignore|breaching`. Alerts firing in the same cycle are grouped. Undelivered alerts are retried, and state persists across restarts.
- Notifiers: Slack webhooks (urgent channel, rate limit, retries honouring `Retry-After`, mrkdwn escaping, webhook URLs kept out of errors) and SES email for urgent alerts (escaped HTML and plain text).
- Strict config and rules (unknown fields are errors), `-check` to validate, `/healthz` that turns 503 when the loop stalls, `-healthcheck` for distroless health checks.
- 46 tests; CI with gofmt, vet, staticcheck, race tests, govulncheck, Trivy image scan and a container smoke test.
