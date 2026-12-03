package benchmark

import (
	"context"
	"testing"
)

func TestReachabilityBenchmark(t *testing.T) {
	result, err := Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Log("\n" + FormatText(result))
	if len(result.Failures) > 0 {
		t.Fatalf("%d benchmark failures", len(result.Failures))
	}
	if result.Recall != 1 {
		t.Fatalf("recall: %.3f", result.Recall)
	}
	if result.Precision != 1 {
		t.Fatalf("precision: %.3f", result.Precision)
	}
	if result.ReachabilityAcc != 1 {
		t.Fatalf("reachability accuracy: %.3f", result.ReachabilityAcc)
	}
	if result.Cases != 12 || result.Expected != 12 {
		t.Fatalf("corpus changed unexpectedly: cases=%d expected=%d", result.Cases, result.Expected)
	}
}
