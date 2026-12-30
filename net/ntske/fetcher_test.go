package ntske

import (
	"context"
	"log/slog"
	"net"
	"testing"
	"time"
)

func TestFetcherCookies(t *testing.T) {
	var f Fetcher
	for i := range 2 * maxNumCookies {
		f.StoreCookie([]byte{byte(i)})
	}
	if n := len(f.data.Cookie); n != maxNumCookies {
		t.Fatalf("%d cookies stored, want %d", n, maxNumCookies)
	}
	for i := range maxNumCookies {
		data, err := f.FetchData(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		// The oldest cookies were dropped, the others come in their order.
		if c := data.Cookie[0]; len(c) != 1 || c[0] != byte(maxNumCookies+i) {
			t.Errorf("fetch %d returned cookie %v", i, c)
		}
	}
	if n := len(f.data.Cookie); n != 0 {
		t.Errorf("%d cookies left, want 0", n)
	}
}

// A key exchange that does not complete by the deadline fails and leaves no
// data behind.
func TestFetcherDeadline(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	go func() {
		for {
			c, err := l.Accept() // accepts, but never answers
			if err != nil {
				return
			}
			defer func() { _ = c.Close() }()
		}
	}()
	host, port, _ := net.SplitHostPort(l.Addr().String())
	var f Fetcher
	f.Log = slog.Default()
	f.TLSConfig.ServerName = host
	f.Port = port
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = f.FetchData(ctx)
	if err == nil {
		t.Fatal("key exchange with a silent server succeeded")
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("key exchange took %v with a deadline of 100ms", d)
	}
	if len(f.data.Cookie) != 0 {
		t.Errorf("%d cookies left after a failed key exchange", len(f.data.Cookie))
	}
}
