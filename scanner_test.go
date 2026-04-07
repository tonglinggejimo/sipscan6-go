package main

import (
	"bufio"
	"bytes"
	"context"
	crand "crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func extractCallID(message string) string {
	for _, line := range splitSIPLines(message) {
		if strings.HasPrefix(strings.ToLower(line), "call-id:") {
			return strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
		}
	}
	return ""
}

func makeTestTLSConfig(t *testing.T) *tls.Config {
	t.Helper()

	key, err := rsa.GenerateKey(crand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 62)
	serial, err := crand.Int(crand.Reader, serialLimit)
	if err != nil {
		t.Fatalf("generate serial: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "::1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
		},
		IPAddresses: []net.IP{net.ParseIP("::1")},
	}

	der, err := x509.CreateCertificate(crand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("load key pair: %v", err)
	}

	return &tls.Config{Certificates: []tls.Certificate{cert}}
}

func TestParseTransports(t *testing.T) {
	got, err := parseTransports("udp, TCP ,tls,udp")
	if err != nil {
		t.Fatalf("parseTransports: %v", err)
	}
	want := []Transport{TransportUDP, TransportTCP, TransportTLS}
	if len(got) != len(want) {
		t.Fatalf("unexpected transport count: got=%v want=%v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("unexpected transport order: got=%v want=%v", got, want)
		}
	}
}

func TestBuildRequestIPv6(t *testing.T) {
	target := Target{Original: "2001:db8::1", Host: "2001:db8::1", Port: 5060}
	msg := buildRequest("OPTIONS", "2001:db8::2", 43210, target, "ua", "100", "100", "branch", "callid", "tag")
	if !strings.Contains(msg, "OPTIONS sip:100@[2001:db8::1] SIP/2.0") {
		t.Fatalf("missing IPv6 Request-URI: %q", msg)
	}
	if !strings.Contains(msg, "Via: SIP/2.0/UDP [2001:db8::2]:43210") {
		t.Fatalf("missing IPv6 Via: %q", msg)
	}
	if !strings.Contains(msg, "Contact: <sip:100@[2001:db8::2]:43210;transport=UDP>") {
		t.Fatalf("missing IPv6 Contact: %q", msg)
	}
}

func TestBuildRequestRegisterUsesDomainURI(t *testing.T) {
	target := Target{Original: "2001:db8::1", Host: "2001:db8::1", Port: 5060}
	msg := buildRequest("REGISTER", "2001:db8::2", 43210, target, "ua", "100", "100", "branch", "callid", "tag")
	if !strings.Contains(msg, "REGISTER sip:[2001:db8::1] SIP/2.0") {
		t.Fatalf("missing REGISTER domain URI: %q", msg)
	}
}

func TestBuildRequestTCP(t *testing.T) {
	target := Target{Original: "2001:db8::1", Host: "2001:db8::1", Port: 5060}
	msg := buildRequestForTransport(TransportTCP, "OPTIONS", "2001:db8::2", 43210, target, "ua", "100", "100", "branch", "callid", "tag")
	if !strings.Contains(msg, "Via: SIP/2.0/TCP [2001:db8::2]:43210") {
		t.Fatalf("missing TCP Via: %q", msg)
	}
	if !strings.Contains(msg, "Contact: <sip:100@[2001:db8::2]:43210;transport=TCP>") {
		t.Fatalf("missing TCP Contact: %q", msg)
	}
}

func TestBuildRequestTLS(t *testing.T) {
	target := Target{Original: "2001:db8::1", Host: "2001:db8::1", Port: 5061}
	msg := buildRequestForTransport(TransportTLS, "OPTIONS", "2001:db8::2", 43210, target, "ua", "100", "100", "branch", "callid", "tag")
	if !strings.Contains(msg, "OPTIONS sips:100@[2001:db8::1] SIP/2.0") {
		t.Fatalf("missing TLS Request-URI: %q", msg)
	}
	if !strings.Contains(msg, "Via: SIP/2.0/TLS [2001:db8::2]:43210") {
		t.Fatalf("missing TLS Via: %q", msg)
	}
	if !strings.Contains(msg, "Contact: <sips:100@[2001:db8::2]:43210>") {
		t.Fatalf("missing TLS Contact: %q", msg)
	}
}

func TestFormatSIPHostStripsZone(t *testing.T) {
	got := formatSIPHost("fe80::1%en0")
	if got != "[fe80::1]" {
		t.Fatalf("unexpected formatted host: %q", got)
	}
}

func TestParseTargetBracketedIPv6WithoutPort(t *testing.T) {
	target, err := parseTarget("[2001:db8::1]", 5060)
	if err != nil {
		t.Fatalf("parseTarget: %v", err)
	}
	if target.Host != "2001:db8::1" || target.Port != 5060 {
		t.Fatalf("unexpected target: %+v", target)
	}
}

func TestParseTargetPipeIPv6WithPort(t *testing.T) {
	target, err := parseTarget("2001:0200:0000:7825:0000:0000:0022:0008|5060", 5090)
	if err != nil {
		t.Fatalf("parseTarget: %v", err)
	}
	if target.Host != "2001:0200:0000:7825:0000:0000:0022:0008" || target.Port != 5060 {
		t.Fatalf("unexpected target: %+v", target)
	}
}

func TestSameRemoteRequiresZoneMatchForLinkLocal(t *testing.T) {
	target := Target{Original: "fe80::1%en0", Host: "fe80::1%en0", Port: 5060}
	addr := &net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: 5060, Zone: "en1"}
	if sameRemote(addr, target) {
		t.Fatalf("expected zone mismatch to fail")
	}
	addr.Zone = "en0"
	if !sameRemote(addr, target) {
		t.Fatalf("expected zone match to pass")
	}
}

func TestRegisterHeuristicClassification(t *testing.T) {
	resp, ok := parseSIPResponse([]byte("SIP/2.0 401 Unauthorized\r\nUser-Agent: Softphone\r\nCall-ID: abc\r\n\r\n"))
	if !ok {
		t.Fatalf("parseSIPResponse failed")
	}
	if resp.Type != "Device" {
		t.Fatalf("expected base parser to classify User-Agent response as Device, got %q", resp.Type)
	}
	respType := resp.Type
	switch resp.Code {
	case 401:
		respType = "Server"
	case 405:
		respType = "Device"
	}
	if respType != "Server" {
		t.Fatalf("expected REGISTER heuristic to classify 401 as Server, got %q", respType)
	}
}

func TestFingerprintAsteriskPBX(t *testing.T) {
	raw := strings.Join([]string{
		"SIP/2.0 401 Unauthorized",
		"Server: Asterisk PBX 18.0",
		"To: <sip:100@example.com>;tag=as1234abcd",
		`WWW-Authenticate: Digest realm="asterisk", nonce="abc"`,
		"Call-ID: abc",
		"",
		"",
	}, "\r\n")
	resp, ok := parseSIPResponse([]byte(raw))
	if !ok {
		t.Fatalf("parseSIPResponse failed")
	}
	got := fingerprintResponse("REGISTER", "Server", resp)
	if got != "Asterisk PBX" {
		t.Fatalf("unexpected fingerprint: %q", got)
	}
}

func TestProbeTargetIPv6(t *testing.T) {
	server, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.ParseIP("::1"), Port: 0})
	if err != nil {
		t.Fatalf("listen server: %v", err)
	}
	defer server.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 8192)
		_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, addr, err := server.ReadFromUDP(buf)
		if err != nil {
			return
		}
		callID := extractCallID(string(buf[:n]))
		resp := strings.Join([]string{
			"SIP/2.0 200 Ok",
			"Server: MockSIP/1.0",
			"To: <sip:100@example.com>;tag=abc123",
			"From: <sip:100@example.com>;tag=def456",
			fmt.Sprintf("Call-ID: %s", callID),
			"CSeq: 1 OPTIONS",
			"Content-Length: 0",
			"",
			"",
		}, "\r\n")
		_, _ = server.WriteToUDP([]byte(resp), addr)
	}()

	conn, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6zero, Port: 0})
	if err != nil {
		t.Fatalf("listen worker: %v", err)
	}
	defer conn.Close()

	cfg := Config{Method: "OPTIONS", Timeout: time.Second, Retries: 1, LocalIP: "2001:db8::2", UA: "sipscan6-go", FromUser: "100", ToUser: "100"}
	target := Target{Original: "::1", Host: "::1", Port: server.LocalAddr().(*net.UDPAddr).Port}
	result, err := probeTarget(conn, cfg, target)
	if err != nil {
		t.Fatalf("probeTarget: %v", err)
	}
	if result.StatusCode != 200 || result.Type != "Server" || result.UserAgent != "MockSIP/1.0" || result.Proto != "UDP" {
		t.Fatalf("unexpected result: %+v", result)
	}
	<-done
}

func TestProbeTCPIPv6(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatalf("listen tcp server: %v", err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		msg, err := readSIPMessage(bufio.NewReader(conn))
		if err != nil {
			return
		}
		callID := extractCallID(string(msg))
		resp := strings.Join([]string{
			"SIP/2.0 100 Trying",
			fmt.Sprintf("Call-ID: %s", callID),
			"Content-Length: 0",
			"",
			"",
			"SIP/2.0 200 Ok",
			"Server: MockTCP/1.0",
			"To: <sip:100@example.com>;tag=abc123",
			fmt.Sprintf("Call-ID: %s", callID),
			"CSeq: 1 OPTIONS",
			"Content-Length: 0",
			"",
			"",
		}, "\r\n")
		_, _ = conn.Write([]byte(resp))
	}()

	cfg := Config{Method: "OPTIONS", Timeout: time.Second, Retries: 1, LocalIP: "2001:db8::2", UA: "sipscan6-go", FromUser: "100", ToUser: "100"}
	target := Target{Original: "::1", Host: "::1", Port: ln.Addr().(*net.TCPAddr).Port}
	result, err := probeTCP(cfg, target)
	if err != nil {
		t.Fatalf("probeTCP: %v", err)
	}
	if result.StatusCode != 200 || result.Type != "Server" || result.UserAgent != "MockTCP/1.0" || result.Proto != "TCP" {
		t.Fatalf("unexpected result: %+v", result)
	}
	<-done
}

func TestProbeTLSIPv6(t *testing.T) {
	tlsCfg := makeTestTLSConfig(t)
	ln, err := tls.Listen("tcp6", "[::1]:0", tlsCfg)
	if err != nil {
		t.Fatalf("listen tls server: %v", err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		msg, err := readSIPMessage(bufio.NewReader(conn))
		if err != nil {
			return
		}
		callID := extractCallID(string(msg))
		resp := strings.Join([]string{
			"SIP/2.0 200 Ok",
			"Server: MockTLS/1.0",
			"To: <sips:100@example.com>;tag=abc123",
			fmt.Sprintf("Call-ID: %s", callID),
			"CSeq: 1 OPTIONS",
			"Content-Length: 0",
			"",
			"",
		}, "\r\n")
		_, _ = conn.Write([]byte(resp))
	}()

	cfg := Config{Method: "OPTIONS", Timeout: time.Second, Retries: 1, LocalIP: "2001:db8::2", UA: "sipscan6-go", FromUser: "100", ToUser: "100", TLSInsecure: true}
	target := Target{Original: "::1", Host: "::1", Port: ln.Addr().(*net.TCPAddr).Port}
	result, err := probeTLS(cfg, target)
	if err != nil {
		t.Fatalf("probeTLS: %v", err)
	}
	if result.StatusCode != 200 || result.Type != "Server" || result.UserAgent != "MockTLS/1.0" || result.Proto != "TLS" {
		t.Fatalf("unexpected result: %+v", result)
	}
	<-done
}

func TestRunEmitsPositiveResult(t *testing.T) {
	server, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.ParseIP("::1"), Port: 0})
	if err != nil {
		t.Fatalf("listen server: %v", err)
	}
	defer server.Close()

	go func() {
		buf := make([]byte, 8192)
		n, addr, err := server.ReadFromUDP(buf)
		if err != nil {
			return
		}
		callID := extractCallID(string(buf[:n]))
		resp := strings.Join([]string{
			"SIP/2.0 401 Unauthorized",
			"Server: MockPBX/2.0",
			"To: <sip:100@example.com>;tag=as1234abcd",
			`WWW-Authenticate: Digest realm="asterisk", nonce="xyz"`,
			fmt.Sprintf("Call-ID: %s", callID),
			"CSeq: 1 REGISTER",
			"Content-Length: 0",
			"",
			"",
		}, "\r\n")
		_, _ = server.WriteToUDP([]byte(resp), addr)
	}()

	cfg := Config{Method: "REGISTER", Port: server.LocalAddr().(*net.UDPAddr).Port, Workers: 1, Timeout: time.Second, Retries: 1, LocalIP: "2001:db8::2", UA: "sipscan6-go", FromUser: "100", ToUser: "100"}
	input := strings.NewReader("::1\n")
	var out bytes.Buffer
	var errOut bytes.Buffer
	if err := run(context.Background(), cfg, input, &out, &errOut); err != nil {
		t.Fatalf("run: %v", err)
	}
	got := out.String()
	if !strings.Contains(got, "::1") || !strings.Contains(got, "401") || !strings.Contains(got, "MockPBX/2.0") || !strings.Contains(got, "Asterisk PBX") {
		t.Fatalf("unexpected output: %q", got)
	}
}

func TestRunMultipleTransports(t *testing.T) {
	tcpLn, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatalf("listen tcp server: %v", err)
	}
	defer tcpLn.Close()
	port := tcpLn.Addr().(*net.TCPAddr).Port

	udpServer, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.ParseIP("::1"), Port: port})
	if err != nil {
		t.Fatalf("listen udp server: %v", err)
	}
	defer udpServer.Close()

	udpDone := make(chan struct{})
	go func() {
		defer close(udpDone)
		buf := make([]byte, 8192)
		_ = udpServer.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, addr, err := udpServer.ReadFromUDP(buf)
		if err != nil {
			return
		}
		callID := extractCallID(string(buf[:n]))
		resp := strings.Join([]string{
			"SIP/2.0 200 Ok",
			"Server: MockUDP/1.0",
			"To: <sip:100@example.com>;tag=abc123",
			fmt.Sprintf("Call-ID: %s", callID),
			"CSeq: 1 OPTIONS",
			"Content-Length: 0",
			"",
			"",
		}, "\r\n")
		_, _ = udpServer.WriteToUDP([]byte(resp), addr)
	}()

	tcpDone := make(chan struct{})
	go func() {
		defer close(tcpDone)
		conn, err := tcpLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		msg, err := readSIPMessage(bufio.NewReader(conn))
		if err != nil {
			return
		}
		callID := extractCallID(string(msg))
		resp := strings.Join([]string{
			"SIP/2.0 200 Ok",
			"Server: MockTCP/2.0",
			"To: <sip:100@example.com>;tag=abc456",
			fmt.Sprintf("Call-ID: %s", callID),
			"CSeq: 1 OPTIONS",
			"Content-Length: 0",
			"",
			"",
		}, "\r\n")
		_, _ = conn.Write([]byte(resp))
	}()

	cfg := Config{
		Method:     "OPTIONS",
		Port:       port,
		Workers:    1,
		Timeout:    time.Second,
		Retries:    1,
		LocalIP:    "2001:db8::2",
		UA:         "sipscan6-go",
		FromUser:   "100",
		ToUser:     "100",
		Transports: []Transport{TransportUDP, TransportTCP},
	}
	input := strings.NewReader(fmt.Sprintf("::1|%d\n", port))
	var out bytes.Buffer
	var errOut bytes.Buffer
	if err := run(context.Background(), cfg, input, &out, &errOut); err != nil {
		t.Fatalf("run: %v", err)
	}

	got := out.String()
	if !strings.Contains(got, "\tUDP\t") || !strings.Contains(got, "MockUDP/1.0") {
		t.Fatalf("missing UDP result: %q", got)
	}
	if !strings.Contains(got, "\tTCP\t") || !strings.Contains(got, "MockTCP/2.0") {
		t.Fatalf("missing TCP result: %q", got)
	}
	<-udpDone
	<-tcpDone
}
