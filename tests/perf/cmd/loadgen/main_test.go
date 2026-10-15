package main

import (
	"encoding/json"
	"testing"
)

func TestBodyIsExactAndValid(t *testing.T) {
	for _, n := range []int{64, 1024, 16384, 262144} {
		b := body(n)
		var v struct {
			Items []struct{ Text string } `json:"items"`
		}
		if len(b) != n || json.Unmarshal(b, &v) != nil {
			t.Fatalf("size %d: got %d bytes, valid %v", n, len(b), json.Unmarshal(b, &v) == nil)
		}
		for _, it := range v.Items {
			if len(it.Text) > 1000 {
				t.Fatalf("size %d: field of %d bytes", n, len(it.Text))
			}
		}
		if len(v.Items) > 400 {
			t.Fatalf("size %d: %d items", n, len(v.Items))
		}
	}
}
