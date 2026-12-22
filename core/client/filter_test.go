package client

import (
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func do(f *Filter, epoch uint64, fwd, ret time.Duration) (time.Duration, error) {
	t0 := time.Unix(1_800_000_000, 0)
	t1 := t0.Add(fwd)
	t2 := t1.Add(10 * time.Microsecond)
	return f.Do(epoch, t0, t1, t2, t2.Add(ret))
}

func TestFilter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const us = time.Microsecond
		f := NewFilter(nil, 1, 8, 30*us)
		check := func(name string, off, want time.Duration, err, wantErr error) {
			t.Helper()
			if off != want || !errors.Is(err, wantErr) {
				t.Errorf("%s: got %v (%v), want %v (%v)", name, off, err, want, wantErr)
			}
		}
		// The true offset is 3 us, only every 5th packet does not queue.
		var off time.Duration
		var err error
		for i := range 60 {
			q := 20 * us
			if i%5 == 0 {
				q = 0
			}
			off, err = do(f, 0, 103*us+q, 97*us)
			time.Sleep(time.Second)
			check("queuing", off, 3*us, err, nil)
		}
		off, err = do(f, 0, 1103*us, 97*us)
		check("long delay", off, 0, err, errFilterRejected)
		off, err = do(f, 0, 123*us, 97*us)
		check("after long delay", off, 3*us, err, nil)
		for range 7 {
			off, err = do(f, 0, 123*us, 97*us)
		}
		check("only queuing", off, 13*us, err, nil)
		off, err = do(f, 1, 600*us, -400*us)
		check("after clock step", off, 500*us, err, nil)
		time.Sleep(luckyPacketWindow + time.Second)
		off, err = do(f, 1, 110*us, 120*us)
		check("after outage", off, -5*us, err, nil)

		f = NewFilter(nil, 1, 1, 30*us)
		for i := range time.Duration(20) {
			off, err = do(f, 0, 100*us+i*us, 100*us)
			check("one packet", off, i*us/2, err, nil)
		}
	})
}
