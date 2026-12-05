package health

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestHealth(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	h := New(time.Minute, func() time.Time { return now })
	get := func() (int, Report) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
		var r Report
		_ = json.Unmarshal(rec.Body.Bytes(), &r)
		return rec.Code, r
	}

	if code, r := get(); code != 200 || r.Status != "starting" {
		t.Fatalf("starting: %d %+v", code, r)
	}
	now = now.Add(3 * time.Minute)
	if code, r := get(); code != 503 || r.Status != "stalled" {
		t.Fatalf("no cycle in three intervals since start: %d %+v", code, r)
	}
	h.Cycle(2, 1, 0)
	if code, r := get(); code != 200 || r.Status != "ok" || r.ActiveAlerts != 2 || r.PendingAlerts != 1 || r.LastCycle == "" {
		t.Fatalf("after a cycle: %d %+v", code, r)
	}
	now = now.Add(2*time.Minute + 59*time.Second)
	if code, _ := get(); code != 200 {
		t.Fatal("still within three intervals")
	}
	now = now.Add(time.Second)
	if code, r := get(); code != 503 || r.Status != "stalled" {
		t.Fatalf("a loop that stopped cycling is unhealthy: %d %+v", code, r)
	}
}
