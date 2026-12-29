package client

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"sync/atomic"
	"time"

	"github.com/scionproto/scion/pkg/snet"

	"example.com/scion-time/base/timemath"
	"example.com/scion-time/net/udp"
)

type ReferenceClock interface {
	MeasureClockOffset(ctx context.Context) (time.Duration, error)
}

// After a first response, a single exchange of a burst times out after
// exchangeTimeoutRTTs times the last round trip time, at least
// exchangeTimeoutMin.
const (
	exchangeTimeoutMin  = 100 * time.Millisecond
	exchangeTimeoutRTTs = 4
)

type ReferenceClockClient struct {
	numOpsInProgress uint32
}

var (
	errNoPath             = errors.New("failed to measure clock offset: no path")
	errUnexpectedAddrType = errors.New("unexpected address type")

	ipMetrics    atomic.Pointer[ipClientMetrics]
	scionMetrics atomic.Pointer[scionClientMetrics]
)

func init() {
	ipMetrics.Store(newIPClientMetrics())
	scionMetrics.Store(newSCIONClientMetrics())
}

func MeasureClockOffsetIP(ctx context.Context, log *slog.Logger,
	ntpc *IPClient, localAddr, remoteAddr *net.UDPAddr, offset time.Duration) (
	off time.Duration, err error) {
	mtrcs := ipMetrics.Load()

	var n int
	log.LogAttrs(ctx, slog.LevelDebug, "measuring clock offset",
		slog.Any("to", remoteAddr),
	)
	if ntpc.InterleavedMode {
		n = 3
	} else {
		n = 1
	}
	deadline, deadlineSet := ctx.Deadline()
	for range n {
		o, e := ntpc.measureClockOffsetIP(ctx, mtrcs, localAddr, remoteAddr, offset)
		if e == nil {
			off, err = o, e
			break
		}
		err = e
		log.LogAttrs(ctx, slog.LevelInfo, "failed to measure clock offset",
			slog.Any("to", remoteAddr),
			slog.Any("error", e),
		)
		if errors.Is(e, ErrFilterRejected) || ctx.Err() != nil ||
			deadlineSet && !time.Now().Before(deadline) {
			break
		}
	}
	return
}

func MeasureClockOffsetSCION(ctx context.Context, log *slog.Logger,
	ntpcs []*SCIONClient, localAddr, remoteAddr udp.UDPAddr, publicIP net.IP, ps []snet.Path,
	offset time.Duration) (
	time.Duration, error) {
	mtrcs := scionMetrics.Load()

	const (
		maxFailures       = 3
		maxSharedFailures = 120
	)

	prevps := make([]snet.Path, len(ntpcs))
	sps := make([]snet.Path, len(ntpcs))
	nsps := 0
	numHealthy := 0
	for i, c := range ntpcs {
		pfp := c.Path()
		if pfp == "" {
			continue
		}
		for j := range len(ps) {
			if p := ps[j]; PathFingerprint(p) == pfp {
				ps[j] = ps[len(ps)-1]
				ps = ps[:len(ps)-1]
				prevps[i] = p
				break
			}
		}
		if prevps[i] != nil && c.Failures() == 0 {
			numHealthy++
		}
	}
	// Replace failing paths only while another path works. If all paths fail,
	// the server or the local network is likely down, and new paths would not
	// help unless the outage persists.
	for i, c := range ntpcs {
		if prevps[i] != nil && (c.Failures() <= maxFailures ||
			numHealthy == 0 && c.Failures() <= maxSharedFailures) {
			sps[i] = prevps[i]
			nsps++
		}
	}
	sel := SelectPaths(ps, len(sps)-nsps, sps...)
	for i, j := 0, 0; j != len(sel); j++ {
		for sps[i] != nil {
			i++
		}
		sps[i] = sel[j]
		nsps++
	}
	for i := range len(ntpcs) {
		if sps[i] == nil && prevps[i] != nil {
			sps[i] = prevps[i]
			nsps++
		}
	}
	if nsps == 0 {
		return 0, errNoPath
	}

	offs := make([]time.Duration, nsps)
	offc := make(chan time.Duration)
	for i := range len(ntpcs) {
		if sps[i] == nil {
			continue
		}
		go func(ctx context.Context, log *slog.Logger, mtrcs *scionClientMetrics,
			ntpc *SCIONClient, localAddr, remoteAddr udp.UDPAddr, publicIP net.IP, p snet.Path,
			offset time.Duration) {
			var err error
			var off time.Duration
			var n int
			via := PathFingerprint(p)
			log.LogAttrs(ctx, slog.LevelDebug, "measuring clock offset",
				slog.Any("to", remoteAddr),
				slog.String("via", via),
				slog.Any("path", p),
			)
			if ntpc.InterleavedMode {
				n = 3
			} else {
				n = 1
			}
			deadline, deadlineSet := ctx.Deadline()
			for range n {
				o, e := ntpc.measureClockOffsetSCION(ctx, mtrcs, localAddr, remoteAddr, publicIP, p, offset)
				if e == nil {
					off, err = o, e
					break
				}
				err = e
				log.LogAttrs(ctx, slog.LevelInfo, "failed to measure clock offset",
					slog.Any("to", remoteAddr),
					slog.String("via", via),
					slog.Any("error", e),
				)
				if errors.Is(e, ErrFilterRejected) || ctx.Err() != nil ||
					deadlineSet && !time.Now().Before(deadline) {
					break
				}
			}
			log.LogAttrs(ctx, slog.LevelInfo, "measured clock offset",
				slog.String("via", via),
				slog.Any("path", p),
				slog.Duration("offset", off),
				slog.Any("error", err),
			)
			if err != nil {
				off = 0 // failed measurements count as offset 0
			}
			offc <- off
		}(ctx, log, mtrcs, ntpcs[i], localAddr, remoteAddr, publicIP, sps[i], offset)
	}
	for i := range offs {
		offs[i] = <-offc
	}
	return timemath.FaultTolerantMidpoint(offs), nil
}

func (c *ReferenceClockClient) MeasureClockOffsets(ctx context.Context,
	refclks []ReferenceClock, offs []time.Duration) {
	if len(offs) != len(refclks) {
		panic("number of result offsets must be equal to the number of reference clocks")
	}
	swapped := atomic.CompareAndSwapUint32(&c.numOpsInProgress, 0, 1)
	if !swapped {
		panic("too many reference clock offset measurements in progress")
	}
	defer func(addr *uint32) {
		swapped := atomic.CompareAndSwapUint32(addr, 1, 0)
		if !swapped {
			panic("inconsistent count of reference clock offset measurements")
		}
	}(&c.numOpsInProgress)

	offc := make(chan time.Duration)
	for _, refclk := range refclks {
		go func(ctx context.Context, refclk ReferenceClock) {
			off, err := refclk.MeasureClockOffset(ctx)
			if err != nil {
				off = 0 // failed measurements count as offset 0
			}
			offc <- off
		}(ctx, refclk)
	}
	for i := range offs {
		offs[i] = <-offc
	}
}
