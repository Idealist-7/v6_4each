package probe

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"time"
)

var (
	domesticDNSv6   = netip.MustParseAddr("2400:3200::1") // AliDNS IPv6
	defaultSTUNHost = "2606:4700:49::"                    // Cloudflare STUN IPv6 literal (avoids FlClash DNS hijack)
)

// resolveAAAA queries AAAA records directly against bypassDNS (e.g. 2400:3200::1) over UDP6,
// bypassing local TUN DNS hijackers (such as FlClash 198.18.0.2).
func resolveAAAA(ctx context.Context, host string, bypassDNS netip.Addr) ([]netip.Addr, error) {
	if !bypassDNS.IsValid() {
		bypassDNS = domesticDNSv6
	}
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: 3 * time.Second}
			return d.DialContext(ctx, "udp6", net.JoinHostPort(bypassDNS.String(), "53"))
		},
	}
	addrs, err := r.LookupNetIP(ctx, "ip6", host)
	if err != nil {
		return nil, err
	}
	return addrs, nil
}

func probeDomesticDNS(stableV6 netip.Addr, port uint16) (float64, bool) {
	la := &net.UDPAddr{IP: net.ParseIP(stableV6.String()), Port: 0}
	ra := &net.UDPAddr{IP: net.ParseIP(domesticDNSv6.String()), Port: 53}
	c, err := net.DialUDP("udp6", la, ra)
	if err != nil {
		return 0, false
	}
	defer c.Close()
	q := []byte{
		0x56, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x02, 'q', 'q', 0x03, 'c', 'o', 'm', 0x00,
		0x00, 0x1c, 0x00, 0x01,
	}
	_ = c.SetDeadline(time.Now().Add(2500 * time.Millisecond))
	t0 := time.Now()
	if _, err := c.Write(q); err != nil {
		return 0, false
	}
	buf := make([]byte, 512)
	if _, err := c.Read(buf); err != nil {
		return 0, false
	}
	return float64(time.Since(t0).Microseconds()) / 1000.0, true
}

func probeSTUN(stableV6 netip.Addr, port uint16) (string, bool, bool) {
	if port == 0 {
		var rb [2]byte
		_, _ = rand.Read(rb[:])
		port = uint16(32768 + uint32(binary.BigEndian.Uint16(rb[:]))%(59999-32768+1))
	}
	la := &net.UDPAddr{IP: net.ParseIP(stableV6.String()), Port: int(port)}
	ra := &net.UDPAddr{IP: net.ParseIP(defaultSTUNHost), Port: 3478}
	c, err := net.DialUDP("udp6", la, ra)
	if err != nil {
		// Fall back to ephemeral port if port is already bound by running transport.
		la.Port = 0
		c, err = net.DialUDP("udp6", la, ra)
		if err != nil {
			return "", false, false
		}
		port = uint16(c.LocalAddr().(*net.UDPAddr).Port)
	}
	defer c.Close()

	req := make([]byte, 20)
	binary.BigEndian.PutUint16(req[0:2], 0x0001)
	binary.BigEndian.PutUint32(req[4:8], 0x2112A442)
	_, _ = rand.Read(req[8:20])
	buf := make([]byte, 512)
	var n int
	var readErr error
	for attempt := 0; attempt < 2; attempt++ {
		if _, err := c.Write(req); err != nil {
			return "", false, false
		}
		_ = c.SetReadDeadline(time.Now().Add(650 * time.Millisecond))
		n, readErr = c.Read(buf)
		if readErr == nil && n >= 20 {
			break
		}
	}
	if readErr != nil || n < 20 {
		return "", false, false
	}
	pos := 20
	for pos+4 <= n {
		at := binary.BigEndian.Uint16(buf[pos : pos+2])
		al := int(binary.BigEndian.Uint16(buf[pos+2 : pos+4]))
		pos += 4
		if pos+al > n {
			break
		}
		val := buf[pos : pos+al]
		if at == 0x0020 && al >= 20 && val[1] == 0x02 {
			xport := binary.BigEndian.Uint16(val[2:4]) ^ 0x2112
			var xip [16]byte
			for i := 0; i < 16; i++ {
				xip[i] = val[4+i] ^ req[4+i]
			}
			mapped := netip.AddrFrom16(xip)
			preserved := mapped == stableV6 && xport == port
			return netip.AddrPortFrom(mapped, xport).String(), preserved, true
		}
		pos += (al + 3) &^ 3
	}
	return "", false, false
}

func detectCarrier(v6 string) string {
	switch {
	case strings.HasPrefix(v6, "2408:"):
		return "中国联通"
	case strings.HasPrefix(v6, "2409:"):
		return "中国移动"
	case strings.HasPrefix(v6, "240e:"):
		return "中国电信"
	case strings.HasPrefix(v6, "2001:da8:"):
		return "教育网 CERNET"
	default:
		return "IPv6 网络"
	}
}
