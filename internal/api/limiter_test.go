package api

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestKeyFetchLimiter(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	client := &http.Client{Transport: &KeyFetchLimiter{MinInterval: 200 * time.Millisecond}}
	get := func(path string) error {
		resp, err := client.Get(srv.URL + path)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	if err := get("/jwks"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		if err := get("/jwks"); err == nil {
			t.Fatal("a refetch within the interval was not throttled")
		}
	}
	// Another URL (discovery) is limited separately.
	if err := get("/.well-known/openid-configuration"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(250 * time.Millisecond)
	if err := get("/jwks"); err != nil {
		t.Fatalf("fetch after the interval: %v", err)
	}
	if hits.Load() != 3 {
		t.Fatalf("%d fetches reached the server, want 3", hits.Load())
	}
}
