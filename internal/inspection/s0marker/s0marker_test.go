package s0marker

import (
	"context"
	"testing"

	"github.com/polynomeer/gatewhale/internal/inspection"
)

func TestMarkers(t *testing.T) {
	var exited []int
	exit = func(code int) { exited = append(exited, code) }
	t.Cleanup(func() { exit = nil })

	insp := Inspector{AllowCrash: true}
	ctx := context.Background()
	req := func(v string) *inspection.Request {
		return &inspection.Request{Headers: []inspection.Header{{Name: ":path", Value: []byte(v)}}}
	}

	if r, err := insp.InspectHeaders(ctx, req("/ok")); err != nil || r.Outcome != inspection.OutcomePass {
		t.Fatalf("clean headers: %+v %v", r, err)
	}
	if r, _ := insp.InspectHeaders(ctx, req("/?q=GW-S0-BLOCK-HEADER")); r.Outcome != inspection.OutcomeSignature {
		t.Fatal("header block marker not detected")
	}
	if _, err := insp.InspectHeaders(ctx, req("/?q=GW-S0-ERROR-HEADER")); err == nil {
		t.Fatal("header error marker not detected")
	}
	if r, _ := insp.InspectBody(ctx, req("/"), []byte("aaGW-S0-BLOCK-BODY")); r.Outcome != inspection.OutcomeSignature {
		t.Fatal("body block marker not detected")
	}
	if _, err := insp.InspectBody(ctx, req("/"), []byte("GW-S0-ERROR-BODY")); err == nil {
		t.Fatal("body error marker not detected")
	}
	insp.InspectHeaders(ctx, req("/?q=GW-S0-CRASH-HEADER"))
	insp.InspectBody(ctx, req("/"), []byte("GW-S0-CRASH-BODY"))
	if len(exited) != 2 || exited[0] != crashExitCode || exited[1] != crashExitCode {
		t.Fatalf("crash exits = %v", exited)
	}

	exited = nil
	Inspector{}.InspectHeaders(ctx, req("/?q=GW-S0-CRASH-HEADER"))
	Inspector{}.InspectBody(ctx, req("/"), []byte("GW-S0-CRASH-BODY"))
	if len(exited) != 0 {
		t.Fatalf("crash markers fired without AllowCrash: %v", exited)
	}
}
