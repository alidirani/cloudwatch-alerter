package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestProbe(t *testing.T) {
	ok := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer ok.Close()
	stalled := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer stalled.Close()
	if probe(ok.URL) != 0 || probe(stalled.URL) != 1 || probe("http://127.0.0.1:1/") != 1 {
		t.Fatal("probe must exit 0 only on a 200")
	}
}
