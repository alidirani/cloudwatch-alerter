// Command alerter watches CloudWatch metrics and HTTP endpoints and sends alerts to Slack and email.
//
//	alerter -config config.yaml -rules rules.yaml    run
//	alerter -config config.yaml -rules rules.yaml -check   validate both files and exit
//	alerter -healthcheck http://127.0.0.1:8090/healthz   exit 0 if healthy (container health checks)
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	"github.com/aws/aws-sdk-go-v2/service/sesv2"

	"github.com/alidirani/cloudwatch-alerter/internal/alerting"
	"github.com/alidirani/cloudwatch-alerter/internal/collector"
	"github.com/alidirani/cloudwatch-alerter/internal/config"
	"github.com/alidirani/cloudwatch-alerter/internal/health"
	"github.com/alidirani/cloudwatch-alerter/internal/models"
	"github.com/alidirani/cloudwatch-alerter/internal/notifier"
	"github.com/alidirani/cloudwatch-alerter/internal/state"
)

// version is set at build time: -ldflags "-X main.version=..."
var version = "dev"

func main() {
	configPath := flag.String("config", "config.yaml", "service settings")
	rulesPath := flag.String("rules", "rules.yaml", "alert rules")
	check := flag.Bool("check", false, "validate the config and rules, then exit")
	healthcheck := flag.String("healthcheck", "", "GET this /healthz URL, exit 0 if healthy, 1 if not")
	flag.Parse()

	if *healthcheck != "" {
		os.Exit(probe(*healthcheck))
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil)).With("version", version)

	cfg, err := config.Load(*configPath, os.Getenv)
	if err != nil {
		fail(log, "config", err)
	}
	rules, err := config.LoadRules(*rulesPath)
	if err != nil {
		fail(log, "rules", err)
	}
	if *check {
		fmt.Printf("ok: %d rules, %d health-check targets\n", len(rules), len(cfg.HealthChecks.Targets))
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, cfg, rules, log); err != nil {
		fail(log, "run", err)
	}
	log.Info("stopped")
}

func run(ctx context.Context, cfg *config.Config, rules []config.Rule, log *slog.Logger) error {
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(cfg.Region))
	if err != nil {
		return fmt.Errorf("aws config: %w", err)
	}

	var notifiers []notifier.Notifier
	if cfg.Slack.Enabled {
		notifiers = append(notifiers, notifier.NewRateLimited(&notifier.Slack{
			Client:     &http.Client{Timeout: 10 * time.Second},
			Webhook:    cfg.Slack.WebhookURL,
			WebhookUrg: cfg.Slack.WebhookURLUrgent,
			Footer:     cfg.Slack.Footer,
			Attempts:   3,
			Backoff:    time.Second,
		}, cfg.Slack.RatePerSecond))
	}
	if cfg.Email.Enabled {
		notifiers = append(notifiers, &notifier.Email{API: sesv2.NewFromConfig(awsCfg), From: cfg.Email.From, To: cfg.Email.To})
	}

	collectors := []interface {
		Collect(context.Context, time.Time) ([]models.Sample, error)
	}{
		&collector.CloudWatch{API: cloudwatch.NewFromConfig(awsCfg), Rules: rules, Lookback: cfg.CloudWatch.Lookback, Period: cfg.CloudWatch.Period},
		&collector.HealthCheck{Client: collector.NewHTTPClient(cfg.HealthChecks.Timeout), Targets: cfg.HealthChecks.Targets, Rules: rules, UserAgent: cfg.HealthChecks.UserAgent, Log: log},
	}

	mgr := alerting.New(alerting.Options{
		Rules:          rules,
		Store:          &state.File{Path: cfg.StateFile},
		Notifiers:      notifiers,
		RenotifyEvery:  cfg.DedupEvery,
		GroupBy:        cfg.GroupBy,
		NotifyResolved: cfg.NotifyOnOK,
		Log:            log,
	})

	hh := health.New(cfg.Interval, nil)
	mux := http.NewServeMux()
	mux.Handle("GET /healthz", hh)
	srv := &http.Server{Addr: cfg.Server.Addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second}
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("health server", "error", err.Error())
		}
	}()
	log.Info("started", "rules", len(rules), "targets", len(cfg.HealthChecks.Targets), "interval", cfg.Interval.String(), "notifiers", len(notifiers))

	cycle := func() {
		// A cycle may use most of an interval, never more: the next one starts on time.
		cctx, cancel := context.WithTimeout(ctx, cfg.Interval*8/10)
		defer cancel()
		now := time.Now()
		var mu sync.Mutex
		var samples []models.Sample
		errs := 0
		var wg sync.WaitGroup
		for _, c := range collectors {
			wg.Add(1)
			go func() {
				defer wg.Done()
				got, err := c.Collect(cctx, now)
				mu.Lock()
				defer mu.Unlock()
				samples = append(samples, got...)
				if err != nil {
					errs++
					log.Error("collect", "error", err.Error())
				}
			}()
		}
		wg.Wait()
		res := mgr.Process(cctx, samples)
		hh.Cycle(res.Active, res.Pending, errs)
		log.Info("cycle", "samples", len(samples), "fired", res.Fired, "renotified", res.Renotified,
			"resolved", res.Resolved, "active", res.Active, "pending", res.Pending, "took_ms", time.Since(now).Milliseconds())
	}

	ticker := time.NewTicker(cfg.Interval)
	defer ticker.Stop()
	cycle()
	for {
		select {
		case <-ctx.Done():
			// The state was saved at the end of the last cycle; just stop serving.
			sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			return srv.Shutdown(sctx)
		case <-ticker.C:
			cycle()
		}
	}
}

// probe is the container health check: distroless images have no curl.
func probe(url string) int {
	c := &http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get(url)
	if err != nil {
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func fail(log *slog.Logger, what string, err error) {
	log.Error(what, "error", err.Error())
	os.Exit(1)
}
