package ntske

import (
	"bufio"
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"time"

	"example.com/scion-time/net/ntp"
)

// AcceptTLSConn accepts an incoming TLS connection from a net.Listener.
func AcceptTLSConn(l net.Listener) (*tls.Conn, error) {
	conn, err := l.Accept()
	if err != nil {
		return nil, err
	}

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		panic("invalid listener type: TLS listener expected")
	}

	return tlsConn, nil
}

func dialTLS(ctx context.Context, hostport string, config *tls.Config) (*tls.Conn, Data, error) {
	config.NextProtos = []string{alpn}

	_, _, err := net.SplitHostPort(hostport)
	if err != nil {
		if !strings.Contains(err.Error(), "missing port in address") {
			return nil, Data{}, err
		}
		hostport = net.JoinHostPort(hostport, strconv.Itoa(ServerPortIP))
	}

	dialer := tls.Dialer{
		NetDialer: &net.Dialer{Timeout: time.Second * 5},
		Config:    config,
	}
	c, err := dialer.DialContext(ctx, "tcp", hostport)
	if err != nil {
		return nil, Data{}, err
	}
	conn := c.(*tls.Conn)

	var data Data
	data.Server, _, err = net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		_ = conn.Close()
		return nil, Data{}, err
	}
	data.Port = ntp.ServerPortIP

	state := conn.ConnectionState()
	if state.NegotiatedProtocol != alpn {
		_ = conn.Close()
		return nil, Data{}, errServerNoNTSKE
	}

	return conn, data, nil
}

func exchangeDataTLS(ctx context.Context, log *slog.Logger, conn *tls.Conn, data *Data) error {
	if deadline, ok := ctx.Deadline(); ok {
		err := conn.SetDeadline(deadline)
		if err != nil {
			return err
		}
	}

	var msg ExchangeMsg

	var nextproto NextProto
	nextproto.NextProto = NTPv4
	msg.AddRecord(nextproto)

	var algo Algorithm
	algo.Algo = []uint16{AES_SIV_CMAC_256}
	msg.AddRecord(algo)

	var end End
	msg.AddRecord(end)

	buf, err := msg.Pack()
	if err != nil {
		return err
	}

	_, err = conn.Write(buf.Bytes())
	if err != nil {
		return err
	}

	reader := bufio.NewReader(conn)
	err = ReadData(ctx, log, reader, data)
	if err != nil {
		return err
	}

	return nil
}
