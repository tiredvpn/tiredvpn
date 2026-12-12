package strategy

import (
	"testing"
	"time"
)

func TestCircuitConfig(t *testing.T) {
	def := DefaultCircuitBreakerConfig()
	tests := []struct {
		name      string
		threshold int
		reset     time.Duration
		wantThr   int
		wantReset time.Duration
		wantMax   time.Duration
	}{
		{"zero keeps defaults", 0, 0, def.FailureThreshold, def.ResetTimeout, def.MaxResetTimeout},
		{"threshold and short reset", 2, 10 * time.Second, 2, 10 * time.Second, def.MaxResetTimeout},
		{"reset above cap raises cap", 0, 10 * time.Minute, def.FailureThreshold, 10 * time.Minute, 10 * time.Minute},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := circuitConfig(tt.threshold, tt.reset)
			if c.FailureThreshold != tt.wantThr || c.ResetTimeout != tt.wantReset || c.MaxResetTimeout != tt.wantMax {
				t.Fatalf("got threshold=%d reset=%v max=%v", c.FailureThreshold, c.ResetTimeout, c.MaxResetTimeout)
			}
		})
	}
}

// TestCircuitThresholdBelowMinSamplesOpens: -circuit-threshold 2 opens the
// breaker after two failures, not after the default MinSamples of five.
func TestCircuitThresholdBelowMinSamplesOpens(t *testing.T) {
	cb := NewCircuitBreakerManager(circuitConfig(2, 0)).Get("s")
	cb.RecordFailure()
	if !cb.CanTry() {
		t.Fatal("breaker open after one failure with threshold 2")
	}
	cb.RecordFailure()
	if cb.CanTry() {
		t.Fatal("breaker still closed after two failures with threshold 2")
	}
}

// TestManagerHonoursCircuitFlags: -circuit-threshold and -circuit-reset used to
// be parsed and logged but never reached the breaker.
func TestManagerHonoursCircuitFlags(t *testing.T) {
	mgr := NewDefaultManager(DefaultManagerConfig{
		ServerAddr:              "203.0.113.10:995",
		Secret:                  []byte("test-secret"),
		CircuitFailureThreshold: 7,
		CircuitResetTimeout:     45 * time.Second,
	})
	cb := mgr.circuitBreakers.Get("any")
	if cb.config.FailureThreshold != 7 || cb.config.ResetTimeout != 45*time.Second {
		t.Fatalf("breaker config = threshold %d, reset %v; want 7, 45s",
			cb.config.FailureThreshold, cb.config.ResetTimeout)
	}
}
