package transport

import (
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func plainTransport() *Plain {
	return &Plain{
		Common: Common{
			Server: "9.9.9.9:53",
		},
		PreferTCP: false,
		UDPBuffer: 1232,
		Timeout:   0,
	}
}

func TestTransportPlainPreferTCP(t *testing.T) {
	tp := plainTransport()
	tp.PreferTCP = true
	reply, err := tp.Exchange(validQuery())
	assert.Nil(t, err)
	assert.Greater(t, len(reply.Answer), 0)
}

func TestTransportPlainInvalidResolver(t *testing.T) {
	tp := plainTransport()
	tp.Server = "127.127.127.127:53"
	_, err := tp.Exchange(validQuery())
	assert.NotNil(t, err)
}

func TestTransportPlainLargeResponse(t *testing.T) {
	msg := dns.Msg{}
	msg.RecursionDesired = true
	msg.Question = []dns.Question{{
		Name:   ".",
		Qtype:  dns.StringToType["AXFR"],
		Qclass: dns.ClassINET,
	}}
	opt := &dns.OPT{
		Hdr: dns.RR_Header{
			Name:   ".",
			Class:  dns.DefaultMsgSize,
			Rrtype: dns.TypeOPT,
		},
	}
	opt.SetDo()
	msg.Extra = append(msg.Extra, opt)

	tp := plainTransport()
	tp.Server = "f.root-servers.net:53"
	reply, err := tp.Exchange(&msg)
	assert.Nil(t, err)
	assert.Greater(t, len(reply.Answer), 0)
}

func startLocalDNSServer(t *testing.T, handler dns.HandlerFunc) (addr string, tcpCalls *atomic.Int32) {
	t.Helper()
	tcpCalls = &atomic.Int32{}

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	addr = pc.LocalAddr().String()

	ln, err := net.Listen("tcp", addr)
	require.NoError(t, err)

	udpReady := make(chan struct{})
	udpSrv := &dns.Server{
		PacketConn:        pc,
		Handler:           handler,
		UDPSize:           dns.MaxMsgSize,
		NotifyStartedFunc: func() { close(udpReady) },
	}

	tcpReady := make(chan struct{})
	tcpSrv := &dns.Server{
		Listener: ln,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			tcpCalls.Add(1)
			handler(w, r)
		}),
		NotifyStartedFunc: func() { close(tcpReady) },
	}

	go func() { _ = udpSrv.ActivateAndServe() }()
	go func() { _ = tcpSrv.ActivateAndServe() }()
	<-udpReady
	<-tcpReady

	t.Cleanup(func() {
		_ = udpSrv.Shutdown()
		_ = tcpSrv.Shutdown()
	})

	return addr, tcpCalls
}

func largeTXTAnswers(name string, count int) []dns.RR {
	rrs := make([]dns.RR, 0, count)
	for i := range count {
		rrs = append(rrs, &dns.TXT{
			Hdr: dns.RR_Header{
				Name:   name,
				Rrtype: dns.TypeTXT,
				Class:  dns.ClassINET,
				Ttl:    300,
			},
			Txt: []string{fmt.Sprintf("record-%02d-%s", i, strings.Repeat("x", 60))},
		})
	}
	return rrs
}

func TestTransportPlainOversizedUDPResponseFallback(t *testing.T) {
	const qname = "large.example."
	answers := largeTXTAnswers(qname, 30) // > 2000 bytes, exceeds default 1232 UDPBuffer

	addr, tcpCalls := startLocalDNSServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(r)
		resp.Answer = answers
		_ = w.WriteMsg(resp)
	})

	msg := new(dns.Msg)
	msg.SetQuestion(qname, dns.TypeTXT)

	tp := &Plain{
		Common:    Common{Server: addr},
		EDNS:      true,
		UDPBuffer: 1232,
		Timeout:   2 * time.Second,
	}

	reply, err := tp.Exchange(msg)
	require.NoError(t, err)
	require.NotNil(t, reply)
	assert.Len(t, reply.Answer, len(answers))
	assert.Equal(t, int32(1), tcpCalls.Load(), "expected fallback to TCP after oversized UDP response")
}

func TestTransportPlainNoEDNSOversizedUDPResponseFallback(t *testing.T) {
	const qname = "large-no-edns.example."
	answers := largeTXTAnswers(qname, 30)

	addr, tcpCalls := startLocalDNSServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(r)
		resp.Answer = answers
		_ = w.WriteMsg(resp)
	})

	msg := new(dns.Msg)
	msg.SetQuestion(qname, dns.TypeTXT)

	tp := &Plain{
		Common:    Common{Server: addr},
		EDNS:      false,
		UDPBuffer: 1232,
		Timeout:   2 * time.Second,
	}

	reply, err := tp.Exchange(msg)
	require.NoError(t, err)
	require.NotNil(t, reply)
	assert.Len(t, reply.Answer, len(answers))
	assert.Equal(t, int32(1), tcpCalls.Load(), "expected fallback to TCP after oversized UDP response without EDNS")
}

func TestTransportPlainTruncatedTCFallback(t *testing.T) {
	const qname = "truncated.example."
	answers := largeTXTAnswers(qname, 30)

	addr, tcpCalls := startLocalDNSServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(r)
		if w.RemoteAddr().Network() == "udp" {
			resp.Truncated = true
		} else {
			resp.Answer = answers
		}
		_ = w.WriteMsg(resp)
	})

	msg := new(dns.Msg)
	msg.SetQuestion(qname, dns.TypeTXT)

	tp := &Plain{
		Common:    Common{Server: addr},
		EDNS:      true,
		UDPBuffer: 1232,
		Timeout:   2 * time.Second,
	}

	reply, err := tp.Exchange(msg)
	require.NoError(t, err)
	require.NotNil(t, reply)
	assert.Len(t, reply.Answer, len(answers))
	assert.Equal(t, int32(1), tcpCalls.Load(), "expected fallback to TCP after TC=1 UDP response")
}
