package client

import (
	"errors"
	"testing"
	"time"

	"example.com/scion-time/core/measurements"
)

// Failed measurements speak for the local clock: they count as offset 0. The
// offsets are from Lausanne, 2026-12-22 20:26:03 UTC, where 3 of 7 paths failed.
func TestCollectMeasurementsCountsFailedAsZero(t *testing.T) {
	offs := []time.Duration{10202, 2902, 7133, 6839}
	ms := make([]measurements.Measurement, 7)
	msc := make(chan measurements.Measurement)
	for i := range len(ms) {
		go func() {
			if i < len(offs) {
				msc <- measurements.Measurement{Offset: offs[i]}
			} else {
				msc <- measurements.Measurement{Offset: 37 * time.Second, Error: errors.New("rejected")}
			}
		}()
	}
	collectMeasurements(ms, msc)
	if off := measurements.FaultTolerantMidpoint(ms).Offset; off != 3419 {
		t.Errorf("got offset %v, want 3.419µs", off)
	}
}
