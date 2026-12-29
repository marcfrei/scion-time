package client

import (
	"context"
	"log/slog"
	"slices"
	"time"
)

// A lucky packet is rejected if its round trip delay deviates by more than
// maxRTDExcess from the floor, the 10th percentile of the round trip delays of
// the lucky packets picked within the preceding window. Compared with a packet
// at the floor, queuing in either direction, or a timestamp error in a single
// direction, then contributes at most maxRTDExcess/2 to a clock offset. Queuing
// that lasts long enough to raise the floor is not detected. Unlike the minimum,
// the percentile is not shifted by a single sample with such an error.
const luckyPacketWindow = 1 * time.Hour

// The offset of an earlier lucky packet is only used up to this age, so that
// after an outage a path does not report an offset from before the outage.
const luckyPacketMaxAge = 1 * time.Minute

type pick struct {
	t        time.Time
	off, rtd time.Duration
	ok       bool
}

type Filter struct {
	// OnPick, if set, is called with every lucky packet and whether the round
	// trip delay gate accepted it.
	OnPick func(off, rtd, floor time.Duration, ok bool)

	log          *slog.Logger
	logCtx       context.Context
	via          string
	size         int
	numPicks     int
	maxRTDExcess time.Duration
	epoch        uint64
	n            int
	lucky        pick
	picks        []pick
}

func NewFilter(log *slog.Logger, size, numPicks int, maxRTDExcess time.Duration) *Filter {
	if size < 1 {
		panic("lucky packet window size must be >= 1")
	}
	if numPicks < 1 {
		panic("number of lucky packets must be >= 1")
	}
	if maxRTDExcess <= 0 {
		panic("lucky packet maximum round trip delay excess must be > 0")
	}
	return &Filter{
		log:          log,
		logCtx:       context.Background(),
		size:         size,
		numPicks:     numPicks,
		maxRTDExcess: maxRTDExcess,
	}
}

// StartBurst discards the samples of an unfinished burst and keeps the
// history. It is to be called at the start of every measurement.
func (f *Filter) StartBurst() {
	f.n = 0
}

// Add adds a sample to the current burst. It returns ErrFilterPending until
// the burst is complete and then the result of Flush. The history is discarded
// if epoch differs from the one of the preceding call.
func (f *Filter) Add(epoch uint64, off, rtd time.Duration) (
	offset time.Duration, err error) {
	if f.epoch != epoch {
		f.epoch = epoch
		f.Reset()
	}

	if f.n == 0 || rtd < f.lucky.rtd {
		f.lucky = pick{off: off, rtd: rtd}
	}
	f.n++
	if f.n < f.size {
		return 0, ErrFilterPending
	}

	return f.pickLucky()
}

// Flush ends the current burst, also if it is incomplete. It returns the offset
// of the packet with the lowest round trip delay among the lucky packets of the
// last numPicks bursts of the last minute that were accepted and are still in
// range of the current floor, ErrFilterRejected if the lucky packet of this
// burst is rejected, or ErrFilterPending if the burst is empty.
func (f *Filter) Flush(epoch uint64) (offset time.Duration, err error) {
	if f.epoch != epoch {
		f.epoch = epoch
		f.Reset()
	}

	if f.n == 0 {
		return 0, ErrFilterPending
	}

	return f.pickLucky()
}

func (f *Filter) pickLucky() (time.Duration, error) {
	x := f.lucky
	x.t = time.Now()
	f.n = 0

	i := 0
	for i != len(f.picks) && x.t.Sub(f.picks[i].t) > luckyPacketWindow {
		i++
	}
	f.picks = append(f.picks[i:], x)
	rtds := make([]time.Duration, len(f.picks))
	for j, p := range f.picks {
		rtds[j] = p.rtd
	}
	slices.Sort(rtds)
	floor := rtds[len(rtds)/10]

	if f.log != nil {
		f.log.LogAttrs(f.logCtx, slog.LevelInfo, "picked lucky packet",
			slog.String("via", f.via),
			slog.Duration("clock offset", x.off),
			slog.Duration("round trip delay", x.rtd),
			slog.Duration("round trip delay floor", floor),
		)
	}
	inRange := func(p pick) bool { return (p.rtd - floor).Abs() <= f.maxRTDExcess }
	ok := inRange(x)
	f.picks[len(f.picks)-1].ok = ok
	if f.OnPick != nil {
		f.OnPick(x.off, x.rtd, floor, ok)
	}
	if !ok {
		return 0, ErrFilterRejected
	}

	n := 0
	now := x.t
	for _, p := range slices.Backward(f.picks) {
		if now.Sub(p.t) > luckyPacketMaxAge {
			break
		}
		if !p.ok || !inRange(p) {
			continue
		}
		if p.rtd < x.rtd {
			x = p
		}
		n++
		if n == f.numPicks {
			break
		}
	}
	return x.off, nil
}

// Reset discards the samples of an unfinished burst and the history, i.e., the
// lucky packets of earlier bursts and with them the round trip delay floor. It
// is to be called if earlier samples no longer apply, e.g., after a change of
// the server or the path. Unlike StartBurst, it makes the filter start over.
func (f *Filter) Reset() {
	f.n = 0
	f.picks = f.picks[:0]
}
