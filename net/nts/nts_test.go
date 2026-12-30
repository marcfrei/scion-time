package nts_test

import (
	"testing"

	"example.com/scion-time/net/nts"
	"example.com/scion-time/net/ntske"
)

// A request asks for as many cookies as are missing in the cache: one cookie
// extension field and one placeholder per missing cookie.
func TestRequestCookiePlaceholders(t *testing.T) {
	data := ntske.Data{C2sKey: make([]byte, 32)}
	for range 6 {
		data.Cookie = append(data.Cookie, make([]byte, 100))
	}
	req, _ := nts.NewRequestPacket(data)
	buf := make([]byte, 48)
	nts.EncodePacket(&buf, &req)
	var got nts.Packet
	err := nts.DecodePacket(&got, buf)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Cookies) != 1 || len(got.CookiePlaceholders) != 2 {
		t.Errorf("%d cookies and %d placeholders decoded, want 1 and 2",
			len(got.Cookies), len(got.CookiePlaceholders))
	}
}
