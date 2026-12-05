package collector

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/alidirani/cloudwatch-alerter/internal/config"
	"github.com/alidirani/cloudwatch-alerter/internal/models"
)

func TestProbes(t *testing.T) {
	var gotUA string
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) { gotUA = r.UserAgent() })
	mux.HandleFunc("/500", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) })
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/ok", http.StatusFound) })
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(2 * time.Second):
		case <-r.Context().Done():
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	targets := []config.Target{
		{Name: "ok", URL: srv.URL + "/ok"},
		{Name: "error", URL: srv.URL + "/500"},
		{Name: "redirect", URL: srv.URL + "/redirect"},
		{Name: "slow", URL: srv.URL + "/slow"},
		{Name: "closed", URL: "http://127.0.0.1:1/"},
	}
	rules := []config.Rule{
		{Name: "all", Type: models.SourceHealthCheck},
		{Name: "only_ok", Type: models.SourceHealthCheck, Targets: []string{"ok"}},
		{Name: "cpu", Type: models.SourceCloudWatch},
	}
	h := &HealthCheck{Client: NewHTTPClient(300 * time.Millisecond), Targets: targets, Rules: rules, UserAgent: "test-alerter"}
	got, err := h.Collect(context.Background(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]float64{}
	for _, s := range got {
		values[s.Rule+"/"+s.Subject] = s.Value
	}
	want := map[string]float64{
		"all/ok": 1, "all/error": 0, "all/redirect": 0, "all/slow": 0, "all/closed": 0,
		"only_ok/ok": 1,
	}
	if len(values) != len(want) {
		t.Fatalf("got %v", values)
	}
	for k, v := range want {
		if values[k] != v {
			t.Errorf("%s: got %v, want %v", k, values[k], v)
		}
	}
	if gotUA != "test-alerter" {
		t.Errorf("user agent %q", gotUA)
	}
}
