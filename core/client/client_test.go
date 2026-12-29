package client

import (
	"context"
	"errors"
	"testing"
	"time"

	"example.com/scion-time/base/timemath"
)

type testRefClock struct {
	off time.Duration
	err error
}

func (c testRefClock) MeasureClockOffset(context.Context) (time.Duration, error) {
	return c.off, c.err
}

// Failed measurements speak for the local clock: they count as offset 0. The
// offsets are from Lausanne, 2026-12-22 20:26:03 UTC, where 3 of 7 paths failed.
func TestFailedMeasurementsCountAsZero(t *testing.T) {
	var refclks []ReferenceClock
	for _, off := range []time.Duration{10202, 2902, 7133, 6839} {
		refclks = append(refclks, testRefClock{off: off})
	}
	for range 3 {
		refclks = append(refclks, testRefClock{off: 37 * time.Second, err: errors.New("rejected")})
	}
	offs := make([]time.Duration, len(refclks))
	var c ReferenceClockClient
	c.MeasureClockOffsets(context.Background(), refclks, offs)
	if off := timemath.FaultTolerantMidpoint(offs); off != 3419 {
		t.Errorf("got offset %v, want 3.419µs", off)
	}
}
