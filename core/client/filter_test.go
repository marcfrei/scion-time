package client

import (
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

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
			off, err = f.Add(0, 3*us+q/2, 200*us+q)
			time.Sleep(time.Second)
			check("queuing", off, 3*us, err, nil)
		}
		off, err = f.Add(0, 503*us, 1200*us)
		check("long delay", off, 0, err, ErrFilterRejected)
		off, err = f.Add(0, 13*us, 220*us)
		check("after long delay", off, 3*us, err, nil)
		for range 7 {
			off, err = f.Add(0, 13*us, 220*us)
		}
		check("only queuing", off, 13*us, err, nil)
		off, err = f.Add(1, 500*us, 200*us)
		check("after clock step", off, 500*us, err, nil)
		time.Sleep(luckyPacketWindow + time.Second)
		off, err = f.Add(1, -5*us, 240*us)
		check("after outage", off, -5*us, err, nil)

		f = NewFilter(nil, 1, 1, 30*us)
		for i := range time.Duration(20) {
			off, err = f.Add(0, i*us/2, 200*us+i*us)
			check("one packet", off, i*us/2, err, nil)
		}

		f = NewFilter(nil, 1, 8, 30*us)
		off, err = f.Add(0, 3*us, 200*us)
		check("before outage", off, 3*us, err, nil)
		time.Sleep(luckyPacketMaxAge + time.Second)
		off, err = f.Add(0, 9*us, 210*us)
		check("after short outage", off, 9*us, err, nil)
		off, err = f.Add(0, 11*us, 220*us)
		check("after short outage, next", off, 9*us, err, nil)

		f = NewFilter(nil, 1, 8, 30*us)
		for range 9 {
			off, err = f.Add(0, 3*us, 200*us)
			check("before short delay", off, 3*us, err, nil)
		}
		off, err = f.Add(0, 999*us, 100*us)
		check("short delay", off, 0, err, ErrFilterRejected)
		off, err = f.Add(0, 5*us, 110*us)
		check("after short delay", off, 5*us, err, nil)

		f = NewFilter(nil, 1, 8, 30*us)
		off, err = f.Add(0, -45*us, 100*us)
		check("before longer delay", off, -45*us, err, nil)
		for range 8 {
			off, err = f.Add(0, 5*us, 200*us)
			check("longer delay", off, 0, err, ErrFilterRejected)
		}
		off, err = f.Add(0, 5*us, 200*us)
		check("after floor rise", off, 5*us, err, nil)

		f = NewFilter(nil, 2, 1, 30*us)
		off, err = f.Add(0, 0, 200*us)
		check("unfinished burst", off, 0, err, ErrFilterPending)
		f.StartBurst()
		off, err = f.Add(0, 5*us, 210*us)
		check("after unfinished burst", off, 0, err, ErrFilterPending)
		off, err = f.Add(0, 10*us, 220*us)
		check("next burst", off, 5*us, err, nil)
		off, err = f.Flush(0)
		check("already flushed", off, 0, err, ErrFilterPending)
		off, err = f.Add(0, 7*us, 214*us)
		check("partial burst", off, 0, err, ErrFilterPending)
		off, err = f.Flush(0)
		check("flush partial burst", off, 7*us, err, nil)
		_, _ = f.Add(0, 0, 200*us)
		off, err = f.Flush(1)
		check("clock step during burst", off, 0, err, ErrFilterPending)
	})
}
