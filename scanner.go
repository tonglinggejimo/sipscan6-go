package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var ErrNoSIPResponse = errors.New("no sip response")
var regexCache sync.Map

type Transport string

const (
	TransportUDP Transport = "UDP"
	TransportTCP Transport = "TCP"
	TransportTLS Transport = "TLS"
)

type Config struct {
	Method        string
	Port          int
	Workers       int
	Timeout       time.Duration
	Retries       int
	LocalIP       string
	UA            string
	FromUser      string
	ToUser        string
	Transports    []Transport
	TLSInsecure   bool
	TLSServerName string
	JSON          bool
}

type Target struct {
	Original string
	Host     string
	Port     int
}

type SIPResponse struct {
	Code      int
	Reason    string
	CallID    string
	Server    string
	UserAgent string
	Type      string
	To        string
	ToTag     string
	Raw       string
}

type ProbeResult struct {
	Target      string  `json:"target"`
	Host        string  `json:"host"`
	Port        int     `json:"port"`
	Proto       string  `json:"proto"`
	StatusCode  int     `json:"status_code"`
	Reason      string  `json:"reason"`
	Type        string  `json:"type"`
	UserAgent   string  `json:"user_agent,omitempty"`
	Fingerprint string  `json:"fingerprint,omitempty"`
	RTTMs       float64 `json:"rtt_ms"`
}

type Counters struct {
	Scanned  atomic.Uint64
	Positive atomic.Uint64
	Errors   atomic.Uint64
}

type ProbeJob struct {
	Target    Target
	Transport Transport
}

func randomToken(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	return hex.EncodeToString(buf)
}

func formatSIPHost(host string) string {
	host = strings.TrimSpace(host)
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" {
			host = addr.WithZone("").String()
		} else {
			host = addr.String()
		}
	}
	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}

func splitHeader(line string) (string, string, bool) {
	idx := strings.IndexByte(line, ':')
	if idx <= 0 {
		return "", "", false
	}
	return strings.TrimSpace(line[:idx]), strings.TrimSpace(line[idx+1:]), true
}

func parseTarget(line string, defaultPort int) (Target, error) {
	line = strings.TrimSpace(line)
	if line == "" {
		return Target{}, errors.New("empty target")
	}

	if strings.Contains(line, "|") {
		parts := strings.SplitN(line, "|", 3)
		if len(parts) < 2 {
			return Target{}, fmt.Errorf("invalid pipe target %q", line)
		}
		host := strings.TrimSpace(parts[0])
		portText := strings.TrimSpace(parts[1])
		if host == "" || portText == "" {
			return Target{}, fmt.Errorf("invalid pipe target %q", line)
		}
		port, err := strconv.Atoi(portText)
		if err != nil {
			return Target{}, fmt.Errorf("invalid pipe target %q: %w", line, err)
		}
		return Target{Original: line, Host: host, Port: port}, nil
	}

	if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
		return Target{
			Original: line,
			Host:     strings.TrimPrefix(strings.TrimSuffix(line, "]"), "["),
			Port:     defaultPort,
		}, nil
	}

	if strings.HasPrefix(line, "[") {
		host, port, err := net.SplitHostPort(line)
		if err != nil {
			return Target{}, err
		}
		p, err := strconv.Atoi(port)
		if err != nil {
			return Target{}, err
		}
		return Target{Original: line, Host: host, Port: p}, nil
	}

	if strings.Count(line, ":") > 1 {
		return Target{Original: line, Host: line, Port: defaultPort}, nil
	}

	if strings.Count(line, ":") == 1 {
		host, port, err := net.SplitHostPort(line)
		if err == nil {
			p, err := strconv.Atoi(port)
			if err != nil {
				return Target{}, err
			}
			return Target{Original: line, Host: host, Port: p}, nil
		}
	}

	return Target{Original: line, Host: line, Port: defaultPort}, nil
}

func parseTransports(value string) ([]Transport, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return []Transport{TransportUDP}, nil
	}

	seen := make(map[Transport]struct{})
	out := make([]Transport, 0, 3)
	for _, part := range strings.Split(value, ",") {
		token := strings.ToUpper(strings.TrimSpace(part))
		if token == "" {
			continue
		}

		var transport Transport
		switch token {
		case string(TransportUDP):
			transport = TransportUDP
		case string(TransportTCP):
			transport = TransportTCP
		case string(TransportTLS):
			transport = TransportTLS
		default:
			return nil, fmt.Errorf("unsupported transport %q", part)
		}

		if _, ok := seen[transport]; ok {
			continue
		}
		seen[transport] = struct{}{}
		out = append(out, transport)
	}

	if len(out) == 0 {
		return nil, errors.New("no valid transports specified")
	}
	return out, nil
}

func formatTransports(transports []Transport) string {
	if len(transports) == 0 {
		return string(TransportUDP)
	}
	parts := make([]string, 0, len(transports))
	for _, transport := range transports {
		parts = append(parts, string(transport))
	}
	return strings.Join(parts, ",")
}

func detectLocalIPv6() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}

	var fallback string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipnet, ok := addr.(*net.IPNet)
			if !ok || ipnet.IP == nil {
				continue
			}
			ip := ipnet.IP
			if ip.To4() != nil || ip.IsMulticast() {
				continue
			}
			if fallback == "" && !ip.IsUnspecified() {
				fallback = ip.String()
			}
			if ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			return ip.String()
		}
	}
	return fallback
}

func buildRequest(method, localHost string, localPort int, target Target, ua, fromUser, toUser, branch, callID, tag string) string {
	return buildRequestForTransport(TransportUDP, method, localHost, localPort, target, ua, fromUser, toUser, branch, callID, tag)
}

func buildRequestForTransport(transport Transport, method, localHost string, localPort int, target Target, ua, fromUser, toUser, branch, callID, tag string) string {
	targetHost := formatSIPHost(target.Host)
	localHost = formatSIPHost(localHost)
	method = strings.ToUpper(method)

	viaProto := string(transport)
	scheme := "sip"
	contactScheme := "sip"
	contactTransport := fmt.Sprintf(";transport=%s", viaProto)
	if transport == TransportTLS {
		scheme = "sips"
		contactScheme = "sips"
		contactTransport = ""
	}

	requestURI := fmt.Sprintf("%s:%s@%s", scheme, toUser, targetHost)
	switch method {
	case "REGISTER", "ACK", "NOTIFY":
		requestURI = fmt.Sprintf("%s:%s", scheme, targetHost)
	}

	lines := []string{
		fmt.Sprintf("%s %s SIP/2.0", method, requestURI),
		fmt.Sprintf("Via: SIP/2.0/%s %s:%d;branch=z9hG4bK-%s;rport", viaProto, localHost, localPort, branch),
		"Max-Forwards: 70",
		fmt.Sprintf("From: <%s:%s@%s>;tag=%s", contactScheme, fromUser, targetHost, tag),
		fmt.Sprintf("To: <%s:%s@%s>", scheme, toUser, targetHost),
		fmt.Sprintf("Call-ID: %s", callID),
		fmt.Sprintf("CSeq: 1 %s", method),
		fmt.Sprintf("Contact: <%s:%s@%s:%d%s>", contactScheme, fromUser, localHost, localPort, contactTransport),
		fmt.Sprintf("User-Agent: %s", ua),
		"Accept: application/sdp",
		"Content-Length: 0",
		"",
		"",
	}
	return strings.Join(lines, "\r\n")
}

func splitSIPLines(text string) []string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	return strings.Split(text, "\n")
}

func parseSIPResponse(data []byte) (SIPResponse, bool) {
	text := string(data)
	lines := splitSIPLines(text)
	if len(lines) == 0 || !strings.HasPrefix(lines[0], "SIP/2.0 ") {
		return SIPResponse{}, false
	}
	parts := strings.SplitN(lines[0], " ", 3)
	if len(parts) < 3 {
		return SIPResponse{}, false
	}
	code, err := strconv.Atoi(parts[1])
	if err != nil {
		return SIPResponse{}, false
	}
	resp := SIPResponse{Code: code, Reason: strings.TrimSpace(parts[2]), Raw: text}
	for _, line := range lines[1:] {
		name, value, ok := splitHeader(line)
		if !ok {
			continue
		}
		switch strings.ToLower(name) {
		case "call-id":
			resp.CallID = value
		case "server":
			resp.Server = value
		case "user-agent":
			resp.UserAgent = value
		case "to":
			resp.To = value
			if idx := strings.Index(strings.ToLower(value), ";tag="); idx >= 0 {
				resp.ToTag = strings.TrimSpace(value[idx+5:])
			}
		}
	}
	if resp.Server != "" {
		resp.Type = "Server"
	} else if resp.UserAgent != "" {
		resp.Type = "Device"
	} else {
		resp.Type = "Unknown"
	}
	return resp, true
}

func regexMatch(pattern, value string) bool {
	if value == "" {
		return false
	}
	if compiled, ok := regexCache.Load(pattern); ok {
		return compiled.(*regexp.Regexp).MatchString(value)
	}
	re := regexp.MustCompile(pattern)
	regexCache.Store(pattern, re)
	return re.MatchString(value)
}

func startsFold(value, prefix string) bool {
	if len(value) < len(prefix) {
		return false
	}
	return strings.EqualFold(value[:len(prefix)], prefix)
}

func containsFold(value, needle string) bool {
	return strings.Contains(strings.ToLower(value), strings.ToLower(needle))
}

func uniqueStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}

func fingerprintResponse(method string, respType string, resp SIPResponse) string {
	fp := make([]string, 0, 8)
	tag := resp.ToTag
	ua := resp.Server
	if ua == "" {
		ua = resp.UserAgent
	}

	if method == "REGISTER" {
		switch resp.Code {
		case 401:
			respType = "Server"
		case 405:
			respType = "Device"
		}
	}

	rawLines := splitSIPLines(resp.Raw)

	add := func(values ...string) {
		fp = append(fp, values...)
	}
	clearAdd := func(values ...string) {
		fp = fp[:0]
		fp = append(fp, values...)
	}

	if respType != "Server" {
		switch {
		case regexMatch(`^[a-fA-F0-9]{6,8}-[a-fA-F0-9]{2,4}$`, tag):
			add("Cisco VoIP Gateway")
		case regexMatch(`^[a-fA-F0-9]{16}i0$`, tag):
			add("Sipura/Linksys SPA")
		}
		if regexMatch(`^[0-9]{5,10}$`, tag) {
			add("Grandstream", "Aastra", "Dahua")
		}
		if regexMatch(`^[0-9]{8,10}$`, tag) {
			add("Fanvil", "eXosip", "Linphone", "Kedacom")
		}
		if regexMatch(`^[a-f0-9]{8}$`, tag) {
			if startsFold(ua, "Z ") {
				clearAdd("Zoiper")
			} else {
				add("Cisco IP Phone", "3CX Phone", "Mitel Border GW", "Abto SIP SDK", "ReadyNet", "Tesira")
			}
		}
		if regexMatch(`^[a-z0-9]{10}$`, tag) {
			add("Panasonic")
			if !startsFold(tag, "as") {
				add("Panasonic", "RM", "Grandstream", "IceWarp")
			}
		}
		if regexMatch(`^[a-z]{8}$`, tag) {
			add("Ozeki VoIP SIP SDK")
		}
		if regexMatch(`^[0-9]{8,10}$`, tag) {
			if startsFold(ua, "Estech") {
				clearAdd("ESI")
			} else {
				add("Draytek", "Yealink", "Cellgate", "Akuvox")
			}
		}
		if regexMatch(`^[a-f0-9]{16}$`, tag) {
			add("Grandstream")
		}
		if regexMatch(`^plcm_`, tag) {
			add("Polycom")
		}
		if regexMatch(`^[a-f0-9]{15}$`, tag) {
			add("Sangoma", "Tandberg")
		}
		if regexMatch(`^[a-f0-9]{32}$`, tag) {
			add("Comrex", "OXO", "InterVideo", "Dahua")
		}
		if regexMatch(`^[0-9a-f]{2}-[0-9]{8,10}$`, tag) {
			add("Sercomm Router")
		}
		if regexMatch(`^[0-9a-f]{6,8}-[0-9a-f]{6,8}-[0-9a-f]{4}-[0-9a-f]{5}-[0-9a-f]{1}-[0-9a-f]{5,8}-[0-9a-f]{6,8}-[0-9a-f]{5,8}$`, tag) ||
			regexMatch(`^[0-9a-f]{7,8}-[0-9a-f]{7,8}-[0-9a-f]{5,6}-[0-9a-f]{8}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}$`, tag) ||
			regexMatch(`^[0-9a-f]{6,8}-[0-9a-f]{10,15}-[0-9a-f]{7,8}-[0-9a-f]{7,8}-[0-9a-f]{7}$`, tag) {
			add("Matrix")
		}
		if regexMatch(`^[0-9a-f]{6,8}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{8}-[0-9a-f]{7,8}-[0-9a-f]{8}$`, tag) {
			if startsFold(ua, "Inventel") {
				add("Livebox")
			} else {
				add("Matrix", "Livebox")
			}
		}
		if regexMatch(`^[0-9a-f]{8}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{5}-[0-9a-f]{5}-[0-9a-f]{8}-[0-9a-f]{5}$`, tag) {
			add("Sagem")
		}
		if regexMatch(`^[0-9a-f]{6,7}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{5}-[0-9a-f]{5,6}-[0-9a-f]{7,8}-[0-9a-f]{5,6}$`, tag) {
			if startsFold(ua, "MediaAccess") {
				add("Technicolor")
			} else {
				add("Thomson", "Technicolor")
			}
		}
		if regexMatch(`^[0-9A-F]{16}$`, tag) {
			add("Fritz")
		}
		if regexMatch(`^ZyXELUA_[0-9]{10}-[0-9]{4}$`, tag) || regexMatch(`^ZyXELUA_`, tag) {
			add("ZyXEL")
		}
		if regexMatch(`^[0-9a-z]{71}$`, tag) {
			switch {
			case startsFold(ua, "Maxwell"):
				add("Gigaset")
			case startsFold(ua, "TSW-"):
				add("Creston")
			default:
				add("Yealink", "TP-Link", "Gigaset", "DoorBird", "Axis", "Digium")
			}
		}
		if regexMatch(`^as[0-9a-f]{8}$`, tag) {
			if startsFold(ua, "FPBX") || startsFold(ua, "IPBX") {
				add("Asterisk PBX")
			} else {
				add("Asterisk PBX", "Huawei", "BeWAN", "XiVO")
			}
		}
		if regexMatch(`^[a-f0-9]{6}-[a-f0-9]{7,8}-[a-f0-9]{4}-[a-f0-9]{5}-[a-f0-9]{7,8}-[a-f0-9]{7,8}-[a-f0-9]{7,8}$`, tag) {
			add("Skype for Business")
		}
		if regexMatch(`^[0-9]{8,10}$`, tag) && startsFold(ua, "ININ") {
			clearAdd("Interactive Intelligence EDGE")
		}
		if regexMatch(`^0\.0\.0\.0\+1\+[0-9a-z]{7,8}\+[0-9a-z]{7,8}$`, tag) {
			add("Calix")
		}
		if regexMatch(`^[0-9a-f]{7}-[0-9]{1}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{6}-[0-9a-f]{8}-[0-9a-f]{6}$`, tag) {
			add("ShoreGear")
		}
		if tag == "123456" {
			add("Alcatel")
		}
		if tag == "" {
			switch {
			case regexMatch(`^[A-Z]{1,2}[0-9]{2,3}\sIP`, ua):
				add("Gigaset")
			case resp.To != "" && !strings.HasPrefix(resp.To, "<"):
				add("Intelbras")
			default:
				add("SNOM", "FortiVoice", "AddPac", "Gigaset", "VTechET", "STL-IP", "Laia", "REDCOM")
			}
		}
		for _, line := range rawLines {
			switch {
			case containsFold(line, `realm="3cxphonesystem"`):
				clearAdd("3CX Phone System")
			case startsFold(line, "x-grandstream-pbx:"):
				add("Grandstream")
			}
		}
	}

	if respType != "Device" || len(fp) == 0 {
		if regexMatch(`^as[0-9a-f]{8}$`, tag) {
			switch {
			case startsFold(ua, "TE"):
				add("Yeastar")
			case startsFold(ua, "FPBX"), startsFold(ua, "IPBX"), startsFold(ua, "MOR"), startsFold(ua, "Asterisk"):
				add("Asterisk PBX")
			case startsFold(ua, "UC"):
				add("Openvox")
			case startsFold(ua, "Aline"):
				add("Aline")
			case startsFold(ua, "Cisco"):
				add("Cisco/SPA")
			case startsFold(ua, "FortiVoice"):
				add("FortiVoice")
			case startsFold(ua, "VoxStack"):
				add("VoxStack")
			case startsFold(ua, "BEC"):
				add("BEC")
			default:
				add("Asterisk PBX")
			}
		}
		if regexMatch(`^[0-9a-z]{71}$`, tag) {
			switch {
			case startsFold(ua, "FPBX"), startsFold(ua, "IPBX"):
				add("Asterisk PBX")
			case startsFold(ua, "FortiVoice"):
				add("FortiVoice")
			default:
				add("Asterisk PBX", "Yeastar", "Grandstream", "TP-Link", "SylkServer", "ESI", "ClearlyIP")
			}
		}
		if regexMatch(`^[a-z0-9A-Z]{11}.[a-z0-9A-Z]{32}.[0-9]{1}$`, tag) {
			add("Asterisk PBX")
		}
		if regexMatch(`^[a-f0-9]{32}.[a-f0-9]{2,8}$`, tag) {
			switch {
			case startsFold(ua, "OpenSIPS"):
				add("OpenSIPS SIP Proxy")
			case startsFold(ua, "Siedle"):
				add("Siedle")
			default:
				add("Kamailio SIP Proxy")
			}
		}
		if regexMatch(`^DL[a-f0-9]{10}$`, tag) {
			add("LifeSize Media Server")
		}
		if regexMatch(`^[a-zA-Z0-9]{13}$`, tag) {
			add("FreeSWITCH")
		}
		if regexMatch(`^[0-9a-z]{4}[\.-][0-9a-z]{32}$`, tag) {
			add("OpenSIPS SIP Proxy")
		}
		if regexMatch(`^[0-9A-F]{8}-[0-9A-F]{16}-[0-9A-F]{8}$`, tag) {
			add("SEMS")
		}
		if regexMatch(`^[0-9]{10}$`, tag) && startsFold(ua, "Desk") && len(ua) >= 10 && strings.EqualFold(ua[5:10], "Phone") {
			clearAdd("OpenScape")
		}
		if regexMatch(`^[0-9A-F]{3,4}$`, tag) {
			add("OneAccess")
		}
		if regexMatch(`^[0-9A-F]{1}-[0-9A-F]{8}-[0-9A-F]{16}-[0-9A-F]{8}$`, tag) {
			add("Yeti")
		}
		if regexMatch(`^[0-9a-z]{10}$`, tag) {
			add("Brekeke", "MediaCore", "XiVO")
		}

		if len(fp) == 0 {
			if regexMatch(`^[a-fA-F0-9]{6,8}-[a-fA-F0-9]{1,4}$`, tag) {
				add("Cisco SIP Gateway")
			}
			if regexMatch(`^[a-f0-9]{18}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`, tag) {
				add("Epygi Quadro")
			}
			if regexMatch(`^[a-f0-9]{16}$`, tag) {
				add("Tandberg", "Algo")
			}
			if regexMatch(`^[0-9a-f]{19,20}$`, tag) {
				add("Ingate", "SIParator", "StarkPBX")
			}
			if regexMatch(`^[0-9]{5,10}$`, tag) {
				add("Panasonic", "OpenScape", "Aastra", "SNOM")
			}
			if regexMatch(`^[0-9]{8,10}$`, tag) {
				add("Yate", "Mediatrix", "MediaCore")
			}
			if regexMatch(`^[0-9]{10}$`, tag) {
				add("M5T")
			}
			if regexMatch(`^[0-9a-f]{16}-[0-9a-f]{8}$`, tag) {
				add("ZTE")
			}
			if regexMatch(`^[0-9A-Z]{32}$`, tag) {
				add("RTC")
			}
			if regexMatch(`^[0-9a-f]{32}$`, tag) {
				add("PhonerLite")
			}
			if regexMatch(`^[0-9a-z]{16}$`, tag) {
				add("Cisco")
			}
			if regexMatch(`^[0-9a-z]{17,18}$`, tag) {
				add("Cisco/SPA")
			}
			if regexMatch(`^1c[0-9]{9,10}$`, tag) {
				add("Mediant SBC")
			}
			if regexMatch(`^[0-9A-F]{8}$`, tag) {
				add("CommuniGate")
			}
			if regexMatch(`^[0-9A-F]{24}$`, tag) {
				add("NEC")
			}
			if regexMatch(`^[0-9A-Z]{18}$`, tag) {
				add("Aastra")
			}
			if regexMatch(`^[a-f0-9]{7}-[a-f0-9]{6}$`, tag) && startsFold(ua, "SONUS") {
				add("Skype for Business")
			}
		}

		if tag == "12345678" {
			add("Alcatel")
		}
		if tag == "" {
			if startsFold(ua, "Acano") {
				add("Cisco Meeting Server")
			} else {
				add("Aastra SIP Server", "Yate SIP Server", "Epygi Quadro")
			}
		}

		for _, line := range rawLines {
			switch {
			case startsFold(line, "av-global-session-id:"):
				add("Avaya Session Manager")
			case startsFold(line, "www-authenticate:") && containsFold(line, `realm="asterisk"`):
				clearAdd("Asterisk PBX")
			case startsFold(line, "o=ciscosystemssip-gw-useragent"):
				add("Cisco SIP Gateway")
			}
		}
	}

	fp = uniqueStrings(fp)
	for _, candidate := range fp {
		normalizedUA := strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(ua), " ", ""), "-", "")
		normalizedCandidate := strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(candidate), " ", ""), "-", "")
		if strings.HasPrefix(normalizedUA, normalizedCandidate) {
			return candidate
		}
	}
	if len(fp) == 0 {
		return "Unknown"
	}
	if len(fp) > 3 {
		return "Too many matches"
	}
	return strings.Join(fp, "/")
}

func sameRemote(addr *net.UDPAddr, target Target) bool {
	if addr == nil || addr.Port != target.Port {
		return false
	}
	addrIP, ok := netip.AddrFromSlice(addr.IP)
	if !ok {
		return false
	}
	addrIP = addrIP.Unmap()

	if tip, err := netip.ParseAddr(strings.Trim(target.Host, "[]")); err == nil {
		targetZone := tip.Zone()
		tip = tip.WithZone("").Unmap()
		if tip != addrIP {
			return false
		}
		if targetZone != "" && !strings.EqualFold(targetZone, addr.Zone) {
			return false
		}
		return true
	}

	return strings.EqualFold(addr.IP.String(), target.Host)
}

func classifyResponse(method string, transport Transport, target Target, resp SIPResponse, start time.Time) *ProbeResult {
	ua := resp.Server
	if ua == "" {
		ua = resp.UserAgent
	}
	respType := resp.Type
	if strings.EqualFold(method, "REGISTER") {
		switch resp.Code {
		case 401:
			respType = "Server"
		case 405:
			respType = "Device"
		}
	}
	fingerprint := fingerprintResponse(method, respType, resp)
	return &ProbeResult{
		Target:      target.Original,
		Host:        target.Host,
		Port:        target.Port,
		Proto:       string(transport),
		StatusCode:  resp.Code,
		Reason:      resp.Reason,
		Type:        respType,
		UserAgent:   ua,
		Fingerprint: fingerprint,
		RTTMs:       float64(time.Since(start).Microseconds()) / 1000.0,
	}
}

func readSIPMessage(br *bufio.Reader) ([]byte, error) {
	var header bytes.Buffer
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		header.WriteString(line)
		if strings.TrimRight(line, "\r\n") == "" {
			break
		}
	}

	contentLength := 0
	for _, line := range splitSIPLines(header.String()) {
		name, value, ok := splitHeader(line)
		if !ok {
			continue
		}
		if strings.EqualFold(name, "Content-Length") || strings.EqualFold(name, "l") {
			n, err := strconv.Atoi(strings.TrimSpace(value))
			if err == nil && n > 0 {
				contentLength = n
			}
			break
		}
	}

	body := make([]byte, contentLength)
	if contentLength > 0 {
		if _, err := io.ReadFull(br, body); err != nil {
			return nil, err
		}
	}

	msg := make([]byte, 0, header.Len()+len(body))
	msg = append(msg, header.Bytes()...)
	msg = append(msg, body...)
	return msg, nil
}

func isNegativeProbeError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrNoSIPResponse) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return true
	}

	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}

	msg := strings.ToLower(err.Error())
	negativeFragments := []string{
		"connection refused",
		"connection reset by peer",
		"broken pipe",
		"no route to host",
		"network is unreachable",
		"first record does not look like a tls handshake",
		"tls: handshake failure",
		"tls: protocol version not supported",
		"tls: internal error",
		"tls: bad certificate",
		"remote error: tls:",
	}
	for _, fragment := range negativeFragments {
		if strings.Contains(msg, fragment) {
			return true
		}
	}
	return false
}

func probeTarget(conn *net.UDPConn, cfg Config, target Target) (*ProbeResult, error) {
	localPort := conn.LocalAddr().(*net.UDPAddr).Port
	localIP := cfg.LocalIP
	if localIP == "" {
		localIP = "::"
	}

	branch := randomToken(8)
	callID := randomToken(16)
	tag := randomToken(6)
	payload := buildRequestForTransport(TransportUDP, cfg.Method, localIP, localPort, target, cfg.UA, cfg.FromUser, cfg.ToUser, branch, callID, tag)

	remote, err := net.ResolveUDPAddr("udp6", net.JoinHostPort(target.Host, strconv.Itoa(target.Port)))
	if err != nil {
		return nil, err
	}

	buf := make([]byte, 8192)
	for attempt := 0; attempt < cfg.Retries; attempt++ {
		start := time.Now()
		if _, err := conn.WriteToUDP([]byte(payload), remote); err != nil {
			return nil, err
		}

		deadline := time.Now().Add(cfg.Timeout)
		for {
			if err := conn.SetReadDeadline(deadline); err != nil {
				return nil, err
			}
			n, src, err := conn.ReadFromUDP(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					break
				}
				return nil, err
			}
			if !sameRemote(src, target) {
				continue
			}
			resp, ok := parseSIPResponse(buf[:n])
			if !ok {
				continue
			}
			if resp.CallID != "" && resp.CallID != callID {
				continue
			}
			if resp.Code >= 100 && resp.Code < 200 {
				continue
			}
			return classifyResponse(cfg.Method, TransportUDP, target, resp, start), nil
		}
	}

	return nil, ErrNoSIPResponse
}

func probeReliableConn(conn net.Conn, cfg Config, target Target, transport Transport) (*ProbeResult, error) {
	localPort := 0
	localIP := cfg.LocalIP
	if localAddr, ok := conn.LocalAddr().(*net.TCPAddr); ok {
		localPort = localAddr.Port
		if localIP == "" && localAddr.IP != nil {
			localIP = localAddr.IP.String()
		}
	}
	if localIP == "" {
		localIP = "::"
	}

	branch := randomToken(8)
	callID := randomToken(16)
	tag := randomToken(6)
	payload := buildRequestForTransport(transport, cfg.Method, localIP, localPort, target, cfg.UA, cfg.FromUser, cfg.ToUser, branch, callID, tag)

	start := time.Now()
	deadline := start.Add(cfg.Timeout)
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	if _, err := conn.Write([]byte(payload)); err != nil {
		return nil, err
	}

	br := bufio.NewReader(conn)
	for {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, err
		}
		msg, err := readSIPMessage(br)
		if err != nil {
			if isNegativeProbeError(err) {
				return nil, ErrNoSIPResponse
			}
			return nil, err
		}
		resp, ok := parseSIPResponse(msg)
		if !ok {
			continue
		}
		if resp.CallID != "" && resp.CallID != callID {
			continue
		}
		if resp.Code >= 100 && resp.Code < 200 {
			continue
		}
		return classifyResponse(cfg.Method, transport, target, resp, start), nil
	}
}

func probeTCP(cfg Config, target Target) (*ProbeResult, error) {
	remote := net.JoinHostPort(target.Host, strconv.Itoa(target.Port))
	dialer := &net.Dialer{Timeout: cfg.Timeout}

	for attempt := 0; attempt < cfg.Retries; attempt++ {
		conn, err := dialer.Dial("tcp6", remote)
		if err != nil {
			if isNegativeProbeError(err) {
				continue
			}
			return nil, err
		}

		result, err := probeReliableConn(conn, cfg, target, TransportTCP)
		_ = conn.Close()
		if err == nil {
			return result, nil
		}
		if errors.Is(err, ErrNoSIPResponse) || isNegativeProbeError(err) {
			continue
		}
		return nil, err
	}

	return nil, ErrNoSIPResponse
}

func probeTLS(cfg Config, target Target) (*ProbeResult, error) {
	remote := net.JoinHostPort(target.Host, strconv.Itoa(target.Port))
	dialer := &net.Dialer{Timeout: cfg.Timeout}
	tlsCfg := &tls.Config{
		InsecureSkipVerify: cfg.TLSInsecure,
		ServerName:         cfg.TLSServerName,
	}

	for attempt := 0; attempt < cfg.Retries; attempt++ {
		conn, err := tls.DialWithDialer(dialer, "tcp6", remote, tlsCfg)
		if err != nil {
			if isNegativeProbeError(err) {
				continue
			}
			return nil, err
		}

		result, err := probeReliableConn(conn, cfg, target, TransportTLS)
		_ = conn.Close()
		if err == nil {
			return result, nil
		}
		if errors.Is(err, ErrNoSIPResponse) || isNegativeProbeError(err) {
			continue
		}
		return nil, err
	}

	return nil, ErrNoSIPResponse
}

func writeResult(w *bufio.Writer, jsonOutput bool, result ProbeResult) error {
	if jsonOutput {
		enc := json.NewEncoder(w)
		return enc.Encode(result)
	}
	_, err := fmt.Fprintf(w, "%s\t%d\t%s\t%d\t%s\t%s\t%s\t%s\t%.3f\n",
		result.Host,
		result.Port,
		result.Proto,
		result.StatusCode,
		result.Reason,
		result.Type,
		result.UserAgent,
		result.Fingerprint,
		result.RTTMs,
	)
	return err
}

func run(ctx context.Context, cfg Config, r io.Reader, out io.Writer, errOut io.Writer) error {
	if cfg.Workers < 1 {
		cfg.Workers = 1
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 1500 * time.Millisecond
	}
	if cfg.Retries < 1 {
		cfg.Retries = 1
	}
	if cfg.Method == "" {
		cfg.Method = "OPTIONS"
	}
	cfg.Method = strings.ToUpper(cfg.Method)
	if cfg.UA == "" {
		cfg.UA = "sipscan6-go"
	}
	if cfg.FromUser == "" {
		cfg.FromUser = "100"
	}
	if cfg.ToUser == "" {
		cfg.ToUser = "100"
	}
	if len(cfg.Transports) == 0 {
		cfg.Transports = []Transport{TransportUDP}
	}
	if cfg.LocalIP == "" {
		cfg.LocalIP = detectLocalIPv6()
	}

	fmt.Fprintf(errOut, "[*] method=%s transports=%s workers=%d timeout=%s retries=%d local_ip=%s tls_insecure=%t tls_server_name=%s\n",
		cfg.Method, formatTransports(cfg.Transports), cfg.Workers, cfg.Timeout, cfg.Retries, cfg.LocalIP, cfg.TLSInsecure, cfg.TLSServerName)

	jobs := make(chan ProbeJob, cfg.Workers*2)
	results := make(chan ProbeResult, cfg.Workers*2)
	counters := &Counters{}
	var wg sync.WaitGroup

	writerDone := make(chan error, 1)
	go func() {
		bw := bufio.NewWriter(out)
		for result := range results {
			if err := writeResult(bw, cfg.JSON, result); err != nil {
				writerDone <- err
				return
			}
		}
		writerDone <- bw.Flush()
	}()

	for i := 0; i < cfg.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var udpConn *net.UDPConn
			defer func() {
				if udpConn != nil {
					_ = udpConn.Close()
				}
			}()

			for {
				select {
				case <-ctx.Done():
					return
				case job, ok := <-jobs:
					if !ok {
						return
					}
					counters.Scanned.Add(1)
					var (
						result *ProbeResult
						err    error
					)
					switch job.Transport {
					case TransportUDP:
						if udpConn == nil {
							udpConn, err = net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6zero, Port: 0})
							if err != nil {
								fmt.Fprintf(errOut, "[!] worker UDP listen error: %v\n", err)
								counters.Errors.Add(1)
								return
							}
							_ = udpConn.SetReadBuffer(1 << 20)
							_ = udpConn.SetWriteBuffer(1 << 20)
						}
						result, err = probeTarget(udpConn, cfg, job.Target)
					case TransportTCP:
						result, err = probeTCP(cfg, job.Target)
					case TransportTLS:
						result, err = probeTLS(cfg, job.Target)
					default:
						err = fmt.Errorf("unsupported transport %q", job.Transport)
					}
					if err == nil && result != nil {
						counters.Positive.Add(1)
						select {
						case results <- *result:
						case <-ctx.Done():
							return
						}
						continue
					}
					if err != nil && !errors.Is(err, ErrNoSIPResponse) {
						counters.Errors.Add(1)
					}
				}
			}
		}()
	}

	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		target, err := parseTarget(line, cfg.Port)
		if err != nil {
			fmt.Fprintf(errOut, "[!] skip invalid target %q: %v\n", line, err)
			counters.Errors.Add(1)
			continue
		}
		for _, transport := range cfg.Transports {
			select {
			case jobs <- ProbeJob{Target: target, Transport: transport}:
			case <-ctx.Done():
				close(jobs)
				wg.Wait()
				close(results)
				<-writerDone
				return ctx.Err()
			}
		}
	}
	if err := scanner.Err(); err != nil {
		close(jobs)
		wg.Wait()
		close(results)
		<-writerDone
		return err
	}

	close(jobs)
	wg.Wait()
	close(results)
	if err := <-writerDone; err != nil {
		return err
	}

	fmt.Fprintf(errOut, "[*] scanned=%d positive=%d errors=%d\n", counters.Scanned.Load(), counters.Positive.Load(), counters.Errors.Load())
	return nil
}

func openInput(path string) (io.ReadCloser, error) {
	if path == "" || path == "-" {
		return io.NopCloser(os.Stdin), nil
	}
	return os.Open(path)
}
