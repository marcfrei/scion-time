package client

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"example.com/scion-time/base/metrics"

	"example.com/scion-time/net/ntp"
	"example.com/scion-time/net/nts"
	"example.com/scion-time/net/ntske"
	"example.com/scion-time/net/udp"
)

type IPClient struct {
	Log             *slog.Logger
	DSCP            uint8
	InterleavedMode bool
	Auth            struct {
		Enabled      bool
		NTSKEFetcher ntske.Fetcher
	}
	Filter *Filter
	tsclk  *udp.TimestampingClock
	prev   struct {
		reference  string
		timestamps struct {
			cTx   ntp.Time64
			cRx   ntp.Time64
			sRx   ntp.Time64
			epoch uint64
			at    time.Time
			set   bool
		}
		interleaved bool
	}
}

type ipClientMetrics struct {
	reqsSent                 prometheus.Counter
	reqsSentInterleaved      prometheus.Counter
	pktsReceived             prometheus.Counter
	pktsAuthenticated        prometheus.Counter
	respsAccepted            prometheus.Counter
	respsAcceptedInterleaved prometheus.Counter
}

func newIPClientMetrics() *ipClientMetrics {
	return &ipClientMetrics{
		reqsSent: promauto.NewCounter(prometheus.CounterOpts{
			Name: metrics.IPClientReqsSentN,
			Help: metrics.IPClientReqsSentH,
		}),
		reqsSentInterleaved: promauto.NewCounter(prometheus.CounterOpts{
			Name: metrics.IPClientReqsSentInterleavedN,
			Help: metrics.IPClientReqsSentInterleavedH,
		}),
		pktsReceived: promauto.NewCounter(prometheus.CounterOpts{
			Name: metrics.IPClientPktsReceivedN,
			Help: metrics.IPClientPktsReceivedH,
		}),
		pktsAuthenticated: promauto.NewCounter(prometheus.CounterOpts{
			Name: metrics.IPClientPktsAuthenticatedN,
			Help: metrics.IPClientPktsAuthenticatedH,
		}),
		respsAccepted: promauto.NewCounter(prometheus.CounterOpts{
			Name: metrics.IPClientRespsAcceptedN,
			Help: metrics.IPClientRespsAcceptedH,
		}),
		respsAcceptedInterleaved: promauto.NewCounter(prometheus.CounterOpts{
			Name: metrics.IPClientRespsAcceptedInterleavedN,
			Help: metrics.IPClientRespsAcceptedInterleavedH,
		}),
	}
}

func compareAddrs(x, y netip.Addr) int {
	return x.Unmap().Compare(y.Unmap())
}

func (c *IPClient) Reference() string {
	return c.prev.reference
}

func (c *IPClient) InInterleavedMode() bool {
	return c.InterleavedMode && c.prev.interleaved
}

func (c *IPClient) measureClockOffsetIP(ctx context.Context, mtrcs *ipClientMetrics,
	localAddr, remoteAddr *net.UDPAddr, offset time.Duration) (
	time.Duration, error) {
	laddr, ok := netip.AddrFromSlice(localAddr.IP)
	if !ok {
		panic(errUnexpectedAddrType)
	}
	lport := uint16(localAddr.Port)
	var lc net.ListenConfig
	pconn, err := lc.ListenPacket(ctx, "udp", netip.AddrPortFrom(laddr, lport).String())
	if err != nil {
		return 0, err
	}
	conn := pconn.(*net.UDPConn)
	defer func() { _ = conn.Close() }()
	deadline, deadlineSet := ctx.Deadline()
	var burstEnd time.Time
	if deadlineSet {
		err = conn.SetDeadline(deadline)
		if err != nil {
			return 0, err
		}
		// Stop collecting lucky packet samples after 80% of the time to the
		// deadline, leaving room for the last exchange to complete.
		burstEnd = time.Now().Add(time.Until(deadline) * 4 / 5)
	}
	iface, index := udp.SplitZone(localAddr.Zone)
	if c.tsclk == nil {
		c.tsclk, err = udp.NewTimestampingClock(iface, index)
		if err != nil {
			return 0, err
		}
	}
	err = udp.EnableTimestamping(conn, iface, index)
	if err != nil {
		c.Log.LogAttrs(ctx, slog.LevelError, "failed to enable timestamping", slog.Any("error", err))
	}
	hwts := udp.HardwareTimestamping(iface)
	err = udp.SetDSCP(conn, c.DSCP)
	if err != nil {
		c.Log.LogAttrs(ctx, slog.LevelInfo, "failed to set DSCP", slog.Any("error", err))
	}

	var ntskeData ntske.Data
	if c.Auth.Enabled {
		ntskeData, err = c.Auth.NTSKEFetcher.FetchData(ctx)
		if err != nil {
			c.Log.LogAttrs(ctx, slog.LevelInfo, "failed to fetch key exchange data", slog.Any("error", err))
			return 0, err
		}
		remoteAddr.IP = net.ParseIP(ntskeData.Server)
		remoteAddr.Port = int(ntskeData.Port)
	}
	ip4 := remoteAddr.IP.To4()
	if ip4 != nil {
		remoteAddr.IP = ip4
	}

	reference := remoteAddr.String()

	if reference != c.prev.reference {
		if c.Filter != nil {
			c.Filter.Reset()
		}
		c.prev.reference = reference
		c.prev.timestamps.set = false
		c.prev.interleaved = false
	}

	if c.Filter != nil {
		c.Filter.StartBurst()
	}

	burstDone := func() bool {
		return !burstEnd.IsZero() && !time.Now().Before(burstEnd) ||
			c.Auth.Enabled && !c.Auth.NTSKEFetcher.HasCookie()
	}

	var txid uint32
	var lastRTT time.Duration
	buf := make([]byte, ntp.PacketLen)
	oob := make([]byte, udp.TimestampLen())
exchanges:
	for {
		epoch := c.tsclk.Epoch()
		cTxTime0 := c.tsclk.Now()
		interleavedReq := false

		ntpreq := ntp.Packet{}
		ntpreq.SetVersion(ntp.VersionMax)
		ntpreq.SetMode(ntp.ModeClient)
		if c.InterleavedMode && c.prev.timestamps.set && c.prev.timestamps.epoch == epoch &&
			time.Since(c.prev.timestamps.at) <= luckyPacketMaxAge {
			interleavedReq = true
			ntpreq.OriginTime = c.prev.timestamps.sRx
			ntpreq.ReceiveTime = c.prev.timestamps.cRx
			ntpreq.TransmitTime = c.prev.timestamps.cTx
		} else {
			ntpreq.TransmitTime = ntp.Time64FromTime(cTxTime0)
		}
		ntp.EncodePacket(&buf, &ntpreq)

		var requestID []byte
		var ntsreq nts.Packet
		if c.Auth.Enabled {
			if ntskeData.Cookie == nil {
				ntskeData, err = c.Auth.NTSKEFetcher.FetchData(ctx)
				if err != nil {
					c.Log.LogAttrs(ctx, slog.LevelInfo, "failed to fetch key exchange data", slog.Any("error", err))
					return 0, err
				}
			}
			ntsreq, requestID = nts.NewRequestPacket(ntskeData)
			nts.EncodePacket(&buf, &ntsreq)
			ntskeData.Cookie = nil
		}

		n, err := conn.WriteToUDPAddrPort(buf, remoteAddr.AddrPort())
		if err != nil {
			return 0, err
		}
		if n != len(buf) {
			return 0, errWrite
		}
		xtxid := txid
		txid++
		cTxTime1, id, err := udp.ReadTXTimestamp(conn, xtxid)
		txtsOK := err == nil && id == xtxid
		if err != nil {
			cTxTime1 = cTxTime0
			c.Log.LogAttrs(ctx, slog.LevelError, "failed to read packet tx timestamp",
				slog.Any("error", err))
		} else if id != xtxid {
			cTxTime1 = cTxTime0
			c.Log.LogAttrs(ctx, slog.LevelError, "failed to read packet tx timestamp",
				slog.Uint64("id", uint64(id)), slog.Uint64("expected", uint64(xtxid)))
			txid = id + 1
		}
		mtrcs.reqsSent.Inc()
		if interleavedReq {
			mtrcs.reqsSentInterleaved.Inc()
		}

		// After a first response, time out single exchanges so that a lost
		// packet does not stall sampling until the deadline.
		readDeadline := deadline
		if deadlineSet && lastRTT != 0 {
			t := time.Now().Add(max(exchangeTimeoutMin, exchangeTimeoutRTTs*lastRTT))
			if t.Before(deadline) {
				readDeadline = t
			}
			err = conn.SetReadDeadline(readDeadline)
			if err != nil {
				return 0, err
			}
		}

		const maxNumRetries = 1
		numRetries := 0
		for {
			buf = buf[:cap(buf)]
			oob = oob[:cap(oob)]
			n, oobn, flags, srcAddr, err := conn.ReadMsgUDPAddrPort(buf, oob)
			if err != nil {
				if errors.Is(err, os.ErrDeadlineExceeded) {
					c.Log.LogAttrs(ctx, slog.LevelInfo, "exchange timed out",
						slog.String("to", reference))
					// A late response must not be paired with the next request's
					// timestamps: continue in basic mode.
					c.prev.timestamps.set = false
					if !burstDone() {
						continue exchanges
					}
					if c.Filter != nil {
						off, ferr := c.Filter.Flush(c.tsclk.Epoch())
						if ferr == nil {
							return off, nil
						}
						if !errors.Is(ferr, ErrFilterPending) {
							return 0, ferr
						}
					}
					return 0, err
				}
				if numRetries != maxNumRetries && deadlineSet && time.Now().Before(deadline) {
					c.Log.LogAttrs(ctx, slog.LevelInfo, "failed to read packet", slog.Any("error", err))
					numRetries++
					continue
				}
				return 0, err
			}
			if flags != 0 {
				err = errUnexpectedPacketFlags
				if numRetries != maxNumRetries && deadlineSet && time.Now().Before(deadline) {
					c.Log.LogAttrs(ctx, slog.LevelInfo, "failed to read packet", slog.Int("flags", flags))
					numRetries++
					continue
				}
				return 0, err
			}
			oob = oob[:oobn]
			cRxTime, rxtsErr := udp.TimestampFromOOBData(oob)
			if rxtsErr != nil {
				cRxTime = c.tsclk.Now()
				c.Log.LogAttrs(ctx, slog.LevelError, "failed to read packet rx timestamp", slog.Any("error", rxtsErr))
			}
			buf = buf[:n]
			mtrcs.pktsReceived.Inc()

			if compareAddrs(srcAddr.Addr(), remoteAddr.AddrPort().Addr()) != 0 {
				err = errUnexpectedPacketSource
				if numRetries != maxNumRetries && deadlineSet && time.Now().Before(deadline) {
					c.Log.LogAttrs(ctx, slog.LevelInfo, "received packet from unexpected source")
					numRetries++
					continue
				}
				return 0, err
			}

			var ntpresp ntp.Packet
			err = ntp.DecodePacket(&ntpresp, buf)
			if err != nil {
				if numRetries != maxNumRetries && deadlineSet && time.Now().Before(deadline) {
					c.Log.LogAttrs(ctx, slog.LevelInfo, "failed to decode packet payload", slog.Any("error", err))
					numRetries++
					continue
				}
				return 0, err
			}

			authenticated := false
			var ntsresp nts.Packet
			if c.Auth.Enabled {
				err = nts.DecodePacket(&ntsresp, buf)
				if err != nil {
					if numRetries != maxNumRetries && deadlineSet && time.Now().Before(deadline) {
						c.Log.LogAttrs(ctx, slog.LevelInfo, "failed to decode NTS packet", slog.Any("error", err))
						numRetries++
						continue
					}
					return 0, err
				}

				err = nts.ProcessResponse(buf, ntskeData.S2cKey, &c.Auth.NTSKEFetcher, &ntsresp, requestID)
				if err != nil {
					if numRetries != maxNumRetries && deadlineSet && time.Now().Before(deadline) {
						c.Log.LogAttrs(ctx, slog.LevelInfo, "failed to process NTS packet", slog.Any("error", err))
						numRetries++
						continue
					}
					return 0, err
				}

				authenticated = true
				mtrcs.pktsAuthenticated.Inc()
			}

			interleavedResp := false
			if interleavedReq && ntpresp.OriginTime == ntpreq.ReceiveTime {
				interleavedResp = true
			} else if ntpresp.OriginTime != ntpreq.TransmitTime {
				err = errUnexpectedPacket
				if numRetries != maxNumRetries && deadlineSet && time.Now().Before(deadline) {
					c.Log.LogAttrs(ctx, slog.LevelInfo, "received packet with unexpected type or structure")
					numRetries++
					continue
				}
				return 0, err
			}

			err = ntp.ValidateResponseMetadata(&ntpresp)
			if err != nil {
				return 0, err
			}

			c.Log.LogAttrs(ctx, slog.LevelDebug, "received response",
				slog.Time("at", cRxTime),
				slog.String("from", reference),
				slog.Bool("auth", authenticated),
				slog.Any("data", ntp.PacketLogValuer{Pkt: &ntpresp}),
			)

			tsOK := (!hwts || txtsOK && rxtsErr == nil) && c.tsclk.Epoch() == epoch
			sampleOK := tsOK
			if interleavedResp {
				sampleOK = c.prev.timestamps.epoch == c.tsclk.Epoch()
			}
			if !sampleOK {
				c.prev.timestamps.set = false
				if c.Filter != nil {
					off, ferr := c.Filter.Flush(c.tsclk.Epoch())
					if ferr == nil {
						return off, nil
					}
					if !errors.Is(ferr, ErrFilterPending) {
						return 0, ferr
					}
				}
				return 0, errUnusableTimestamps
			}

			sRxTime := ntp.TimeFromTime64(ntpresp.ReceiveTime, cTxTime0)
			sTxTime := ntp.TimeFromTime64(ntpresp.TransmitTime, cTxTime0)

			var t0, t1, t2, t3 time.Time
			if interleavedResp {
				t0 = ntp.TimeFromTime64(c.prev.timestamps.cTx, cTxTime0)
				t1 = ntp.TimeFromTime64(c.prev.timestamps.sRx, cTxTime0)
				t2 = sTxTime
				t3 = ntp.TimeFromTime64(c.prev.timestamps.cRx, cTxTime0)
			} else {
				t0 = cTxTime1
				t1 = sRxTime
				t2 = sTxTime
				t3 = cRxTime
			}
			// Convert server timestamps to the local time scale
			t1, t2 = t1.Add(offset), t2.Add(offset)

			err = ntp.ValidateResponseTimestamps(t0, t1, t2, t3)
			if err != nil {
				return 0, err
			}

			off := ntp.ClockOffset(t0, t1, t2, t3)
			rtd := ntp.RoundTripDelay(t0, t1, t2, t3)

			mtrcs.respsAccepted.Inc()
			if interleavedResp {
				mtrcs.respsAcceptedInterleaved.Inc()
			}
			c.Log.LogAttrs(ctx, slog.LevelDebug, "evaluated response",
				slog.Time("at", cRxTime),
				slog.String("from", reference),
				slog.Bool("interleaved", interleavedResp),
				slog.Duration("clock offset", off),
				slog.Duration("round trip delay", rtd),
			)

			if c.InterleavedMode {
				c.prev.timestamps.cTx = ntp.Time64FromTime(cTxTime1)
				c.prev.timestamps.cRx = ntp.Time64FromTime(cRxTime)
				c.prev.timestamps.sRx = ntpresp.ReceiveTime
				c.prev.timestamps.epoch = epoch
				c.prev.timestamps.at = time.Now()
				c.prev.timestamps.set = tsOK
				c.prev.interleaved = interleavedResp
			}
			lastRTT = rtd

			if c.Filter != nil {
				off, err = c.Filter.Add(epoch, off, rtd)
				if errors.Is(err, ErrFilterPending) {
					if !burstDone() {
						break
					}
					return c.Filter.Flush(c.tsclk.Epoch())
				}
				if err != nil {
					return 0, err
				}
			}

			return off, nil
		}
	}
}
