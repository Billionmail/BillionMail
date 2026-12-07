package warmup

import (
	"math"
	"testing"
)

func TestScaleWarmupLimitGrowsDaily(t *testing.T) {
	if got := scaleWarmupLimit(1000, 0); got != 1000 {
		t.Fatalf("day 0: got %d, want 1000", got)
	}
	if got := scaleWarmupLimit(1000, 1); got != 1300 {
		t.Fatalf("day 1: got %d, want 1300", got)
	}
}

// Long after the schedule ends the curve must stay positive. Before the cap,
// int(float64) overflowed and returned a negative limit, stopping all sends.
func TestScaleWarmupLimitNeverOverflows(t *testing.T) {
	for _, days := range []int64{60, 132, 200, 1000, 100000} {
		got := scaleWarmupLimit(200000, days)
		if got <= 0 || got > math.MaxInt32 {
			t.Fatalf("day %d: got %d, want 1..MaxInt32", days, got)
		}
	}
	if got := scaleWarmupLimit(200000, 1000); got != maxWarmupLimit {
		t.Fatalf("day 1000: got %d, want the cap %d", got, maxWarmupLimit)
	}
}
