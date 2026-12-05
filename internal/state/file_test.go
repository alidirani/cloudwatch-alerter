package state

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/alidirani/cloudwatch-alerter/internal/models"
)

func TestRoundTrip(t *testing.T) {
	dir := t.TempDir()
	f := &File{Path: filepath.Join(dir, "sub", "alerts.json")}
	st := models.NewState()
	st.Active["cpu|api"] = &models.Alert{Rule: "cpu", Subject: "api", Value: 91, FiredAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	st.Pending["mem|api"] = &models.Pending{Rule: "mem", Subject: "api", Failures: 2}
	if err := f.Save(st); err != nil {
		t.Fatal(err)
	}
	got, err := f.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got.Active["cpu|api"].Value != 91 || got.Pending["mem|api"].Failures != 2 {
		t.Fatalf("round trip lost data: %+v", got)
	}
	info, err := os.Stat(f.Path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the state file is readable by its owner only: %v %v", info.Mode(), err)
	}
	entries, _ := os.ReadDir(filepath.Dir(f.Path))
	if len(entries) != 1 {
		t.Fatalf("no temporary files may be left behind: %v", entries)
	}
}

func TestMissingAndEmptyFilesAreAnEmptyState(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"absent.json", "empty.json"} {
		p := filepath.Join(dir, name)
		if name == "empty.json" {
			_ = os.WriteFile(p, nil, 0o600)
		}
		st, err := (&File{Path: p}).Load()
		if err != nil || st.Active == nil || st.Pending == nil || len(st.Active) != 0 {
			t.Fatalf("%s: %+v %v", name, st, err)
		}
	}
}

func TestACorruptFileIsAnError(t *testing.T) {
	p := filepath.Join(t.TempDir(), "alerts.json")
	_ = os.WriteFile(p, []byte("{not json"), 0o600)
	if _, err := (&File{Path: p}).Load(); err == nil {
		t.Fatal("want a parse error, so the manager logs it and starts empty")
	}
}

func TestOldFilesWithoutMapsLoad(t *testing.T) {
	p := filepath.Join(t.TempDir(), "alerts.json")
	_ = os.WriteFile(p, []byte(`{"updated":"2026-12-01T00:00:00Z"}`), 0o600)
	st, err := (&File{Path: p}).Load()
	if err != nil || st.Active == nil || st.Pending == nil {
		t.Fatalf("%+v %v", st, err)
	}
}
