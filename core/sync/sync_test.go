package sync

import (
	"context"
	"errors"
	"log/slog"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"example.com/scion-time/core/client"
)

const failed = time.Duration(-1)

type testRefClock func() time.Duration

func (c testRefClock) MeasureClockOffset(context.Context) (time.Time, time.Duration, error) {
	if off := c(); off != failed {
		return time.Time{}, off, nil
	}
	return time.Time{}, 0, errors.New("timeout")
}

func TestStepOnlyAtStart(t *testing.T) {
	const s, ms = time.Second, time.Millisecond
	rounds := []struct{ a, b, step time.Duration }{
		{failed, failed, 0},
		{5 * s, failed, 5 * s / 2}, // failed clocks count as 0
		{8 * ms, failed, 0},        // not close enough to end the start
		{5 * s, 5 * s, 5 * s},
		{-10 * ms, -10 * ms, -10 * ms},
		{4 * ms, failed, 0}, // start ends
		{10 * ms, 10 * ms, 0},
		{failed, failed, 0},
		{-5 * s, -5 * s, 0},
	}
	registerer := prometheus.DefaultRegisterer
	t.Cleanup(func() { prometheus.DefaultRegisterer = registerer })
	prometheus.DefaultRegisterer = prometheus.NewRegistry()
	var warnings strings.Builder
	log := slog.New(slog.NewTextHandler(&warnings, &slog.HandlerOptions{Level: slog.LevelWarn}))
	synctest.Test(t, func(t *testing.T) {
		i := 0
		clk := &testClock{}
		clk.onSet = func() { // once per round
			want := []time.Duration(nil)
			if rounds[i].step != 0 {
				want = []time.Duration{rounds[i].step}
			}
			if !slices.Equal(clk.steps, want) {
				t.Errorf("round %d: steps %v, want %v", i, clk.steps, want)
			}
			clk.steps = nil
			i++
			if i == len(rounds) {
				runtime.Goexit() // ends Run
			}
		}
		refClks := []client.ReferenceClock{
			testRefClock(func() time.Duration { return rounds[i].a }),
			testRefClock(func() time.Duration { return rounds[i].b }),
		}
		cfg := Config{ReferenceClockImpact: 1.25, PeerClockImpact: 2.5, SyncInterval: s, SyncTimeout: s / 2, StepOnlyAtStart: true}
		adj := &PIController{Clock: clk, KP: 0.0025, KI: 0.001, StepThreshold: PIControllerDefaultStepThreshold}
		done := make(chan struct{})
		go func() {
			defer close(done)
			Run(log, cfg, adj, refClks, nil)
		}()
		<-done
	})
	if n := strings.Count(warnings.String(), "correcting clock"); n != 5 {
		t.Errorf("%d warnings, want 5", n)
	}
}
