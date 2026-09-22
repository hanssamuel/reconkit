package fingerprint

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

type Service struct {
	Port   int        `json:"port"`
	Kind   string     `json:"kind"`   // http, https, postgres, ssh, unknown
	Detail string     `json:"detail"` // status/server/cert/etc
	TLS    *TLSDetail `json:"tls,omitempty"`
}

// CipherInfo describes one accepted cipher suite from enumeration.
type CipherInfo struct {
	ID      uint16 `json:"id"`
	Name    string `json:"name"`
	Version string `json:"version"` // negotiated TLS version for this suite

	versionID uint16 // negotiated version id (unexported, used for classification)
}

// WeakCipher flags an accepted suite that should not be offered.
type WeakCipher struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// TLSDetail carries cipher-suite enumeration results for a TLS service.
type TLSDetail struct {
	AcceptedCiphers   []CipherInfo `json:"accepted_ciphers,omitempty"`
	NegotiatedVersion string       `json:"negotiated_version,omitempty"`
	WeakCiphers       []WeakCipher `json:"weak_ciphers,omitempty"`
}

// Fingerprint tries lightweight probes on open ports.
func Fingerprint(host string, ports []int, timeout time.Duration) []Service {
	out := []Service{}

	// Restrict TLS probing to known TLS-ish ports to reduce noise.
	tlsPorts := map[int]bool{
		443:   true,
		8443:  true,
		9443:  true,
		9444:  true,
		10443: true,
	}

	for _, p := range ports {
		// HTTP-ish ports (common dev ports too)
		if p == 80 || p == 8080 || p == 8000 || p == 5000 || p == 7000 || p == 8001 {
			if det := httpProbe(host, p, timeout); det != "" {
				out = append(out, Service{Port: p, Kind: "http", Detail: det})
				continue
			}
		}

		// Postgres default
		if p == 5432 {
			if det := postgresProbe(host, p, timeout); det != "" {
				out = append(out, Service{Port: p, Kind: "postgres", Detail: det})
				continue
			}
		}

		// TLS fingerprinting (restricted)
		if tlsPorts[p] {
			det, td := tlsProbe(host, p, timeout)
			if det != "" {
				out = append(out, Service{Port: p, Kind: "https", Detail: det, TLS: td})
				continue
			}
		}

		// SSH common port
		if p == 22 {
			if det := peekLine(host, p, timeout); det != "" {
				out = append(out, Service{Port: p, Kind: "ssh", Detail: det})
				continue
			}
		}

		// Fallback
		if det := peekLine(host, p, timeout); det != "" {
			out = append(out, Service{Port: p, Kind: "unknown", Detail: det})
		} else {
			out = append(out, Service{Port: p, Kind: "unknown", Detail: "open"})
		}
	}

	return out
}

func httpProbe(host string, port int, timeout time.Duration) string {
	addr := fmt.Sprintf("%s:%d", host, port)
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	req := "HEAD / HTTP/1.0\r\nHost: " + host + "\r\n\r\n"
	_, _ = conn.Write([]byte(req))

	reader := bufio.NewReader(conn)

	line, err := reader.ReadString('\n')
	if err != nil {
		return ""
	}
	status := strings.TrimSpace(strings.ReplaceAll(line, "\r", ""))

	server := ""
	for {
		h, err := reader.ReadString('\n')
		if err != nil {
			break
		}
		h = strings.TrimSpace(strings.ReplaceAll(h, "\r", ""))
		if h == "" {
			break
		}
		if strings.HasPrefix(strings.ToLower(h), "server:") {
			server = strings.TrimSpace(h[len("server:"):])
		}
	}

	if server != "" {
		return status + " | Server: " + server
	}
	return status
}

func postgresProbe(host string, port int, timeout time.Duration) string {
	addr := fmt.Sprintf("%s:%d", host, port)
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// Minimal Postgres StartupMessage (protocol 3.0)
	payload := []byte("user\x00x\x00database\x00y\x00\x00")
	length := 8 + len(payload)
	msg := make([]byte, 0, length)
	msg = append(msg,
		byte(length>>24), byte(length>>16), byte(length>>8), byte(length),
		0, 3, 0, 0,
	)
	msg = append(msg, payload...)
	_, _ = conn.Write(msg)

	buf := make([]byte, 256)
	n, _ := conn.Read(buf)
	if n <= 0 {
		return "postgres (open)"
	}

	// Clean non-printable bytes
	raw := buf[:n]
	clean := make([]rune, 0, len(raw))
	for _, b := range raw {
		if b >= 32 && b <= 126 {
			clean = append(clean, rune(b))
		}
	}
	s := strings.TrimSpace(string(clean))
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", " | ")
	if len(s) > 160 {
		s = s[:160] + "..."
	}
	if s == "" {
		return "postgres (auth required)"
	}
	return s
}

func tlsProbe(host string, port int, timeout time.Duration) (string, *TLSDetail) {
	// Try Go TLS first. Some routers reject Go; we fall back to OpenSSL.
	d := &net.Dialer{Timeout: timeout}
	cfg := &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		MaxVersion:         tls.VersionTLS12,
		Renegotiation:      tls.RenegotiateFreelyAsClient,
	}

	// SNI rules:
	// - hostname: use host
	// - IP: many home routers want routerlogin SNI
	if net.ParseIP(host) == nil {
		cfg.ServerName = host
	} else if port == 443 {
		cfg.ServerName = "www.routerlogin.net"
	}

	conn, err := tls.DialWithDialer(d, "tcp", fmt.Sprintf("%s:%d", host, port), cfg)
	if err != nil {
		return opensslTLSProbe(host, port, timeout), nil
	}
	defer conn.Close()

	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return "tls (no cert)", nil
	}

	cert := state.PeerCertificates[0]
	cn := cert.Subject.CommonName
	issuer := cert.Issuer.CommonName
	if cn == "" {
		cn = "(no CN)"
	}
	if issuer == "" {
		issuer = "(no issuer CN)"
	}
	detail := fmt.Sprintf("CN=%s | Issuer=%s | NotAfter=%s", cn, issuer, cert.NotAfter.Format("2006-01-02"))

	// Enumerate accepted cipher suites on the Go-TLS path only.
	td := &TLSDetail{NegotiatedVersion: tlsVersionName(state.Version)}
	for _, c := range enumerateCiphers(host, port, timeout, cfg) {
		td.AcceptedCiphers = append(td.AcceptedCiphers, c)
		if isWeakCipher(c.ID, c.versionID) {
			td.WeakCiphers = append(td.WeakCiphers, WeakCipher{
				Name:   c.Name,
				Reason: weakCipherReason(c.ID, c.versionID),
			})
		}
	}

	return detail, td
}

// enumerateCiphers probes each candidate suite one at a time, offering only
// that suite, and returns the ones the server accepts with their negotiated
// TLS version.
func enumerateCiphers(host string, port int, timeout time.Duration, base *tls.Config) []CipherInfo {
	suiteTimeout := timeout
	if suiteTimeout < time.Second {
		suiteTimeout = time.Second
	}

	candidates := tls.CipherSuites()
	candidates = append(candidates, tls.InsecureCipherSuites()...)

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	accepted := []CipherInfo{}

	for _, cs := range candidates {
		cfg := &tls.Config{
			InsecureSkipVerify: base.InsecureSkipVerify,
			ServerName:         base.ServerName,
			MinVersion:         base.MinVersion,
			MaxVersion:         base.MaxVersion,
			CipherSuites:       []uint16{cs.ID},
		}

		raw, err := (&net.Dialer{Timeout: suiteTimeout}).Dial("tcp", addr)
		if err != nil {
			continue
		}
		_ = raw.SetDeadline(time.Now().Add(suiteTimeout))

		conn := tls.Client(raw, cfg)
		if err := conn.Handshake(); err != nil {
			_ = conn.Close()
			continue
		}
		st := conn.ConnectionState()
		accepted = append(accepted, CipherInfo{
			ID:        cs.ID,
			Name:      tls.CipherSuiteName(cs.ID),
			Version:   tlsVersionName(st.Version),
			versionID: st.Version,
		})
		_ = conn.Close()
	}

	return accepted
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS1.0"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS13:
		return "TLS1.3"
	default:
		return fmt.Sprintf("unknown(0x%04x)", v)
	}
}

// insecureCipherIDs is the set of suites Go marks insecure (RC4, 3DES).
var insecureCipherIDs = func() map[uint16]bool {
	m := map[uint16]bool{}
	for _, cs := range tls.InsecureCipherSuites() {
		m[cs.ID] = true
	}
	return m
}()

// isWeakCipher reports whether an accepted cipher suite is considered weak:
// an insecure suite (RC4/3DES), a version below TLS 1.2, or a CBC-mode suite.
// Pure function, no network.
func isWeakCipher(suiteID uint16, version uint16) bool {
	if version < tls.VersionTLS12 {
		return true
	}
	if insecureCipherIDs[suiteID] {
		return true
	}
	if strings.Contains(tls.CipherSuiteName(suiteID), "CBC") {
		return true
	}
	return false
}

// weakCipherReason explains why an accepted suite was flagged. Empty when
// the suite is not weak. Pure function, no network.
func weakCipherReason(suiteID uint16, version uint16) string {
	if insecureCipherIDs[suiteID] {
		return "insecure suite (RC4, 3DES, or no forward secrecy)"
	}
	if version < tls.VersionTLS12 {
		return "negotiated below TLS 1.2 (" + tlsVersionName(version) + ")"
	}
	if strings.Contains(tls.CipherSuiteName(suiteID), "CBC") {
		return "CBC-mode cipher"
	}
	return ""
}

func opensslTLSProbe(host string, port int, timeout time.Duration) string {
	addr := fmt.Sprintf("%s:%d", host, port)

	sni := host
	if net.ParseIP(host) != nil {
		sni = "www.routerlogin.net"
	}

	cmd := exec.Command("openssl", "s_client", "-connect", addr, "-servername", sni, "-showcerts")
	timer := time.AfterFunc(timeout, func() { _ = cmd.Process.Kill() })
	defer timer.Stop()

	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		if len(msg) > 120 {
			msg = msg[:120] + "..."
		}
		return "openssl tls error: " + msg
	}

	text := string(out)
	begin := strings.Index(text, "-----BEGIN CERTIFICATE-----")
	end := strings.Index(text, "-----END CERTIFICATE-----")
	if begin == -1 || end == -1 || end <= begin {
		return "tls (openssl ok)"
	}
	pem := text[begin : end+len("-----END CERTIFICATE-----")]

	x := exec.Command("openssl", "x509", "-noout", "-subject", "-issuer", "-enddate")
	x.Stdin = strings.NewReader(pem)
	bout, err := x.CombinedOutput()
	if err != nil {
		return "tls (openssl ok)"
	}

	lines := strings.Split(string(bout), "\n")
	subject := ""
	issuer := ""
	notAfter := ""
	for _, ln := range lines {
		l := strings.TrimSpace(ln)
		if strings.HasPrefix(l, "subject=") {
			subject = strings.TrimSpace(strings.TrimPrefix(l, "subject="))
		}
		if strings.HasPrefix(l, "issuer=") {
			issuer = strings.TrimSpace(strings.TrimPrefix(l, "issuer="))
		}
		if strings.HasPrefix(l, "notAfter=") {
			notAfter = strings.TrimSpace(strings.TrimPrefix(l, "notAfter="))
		}
	}

	cn := ""
	for _, p := range strings.Split(subject, ",") {
		p = strings.TrimSpace(p)
		if strings.HasPrefix(p, "CN=") {
			cn = strings.TrimPrefix(p, "CN=")
			break
		}
	}
	if cn == "" {
		cn = "(no CN)"
	}
	if issuer == "" {
		issuer = "(unknown issuer)"
	}
	if notAfter == "" {
		notAfter = "(unknown expiry)"
	}

	return fmt.Sprintf("CN=%s | Issuer=%s | NotAfter=%s", cn, issuer, notAfter)
}

func peekLine(host string, port int, timeout time.Duration) string {
	addr := fmt.Sprintf("%s:%d", host, port)
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	buf := make([]byte, 128)
	n, _ := conn.Read(buf)
	if n <= 0 {
		return ""
	}
	s := strings.TrimSpace(string(buf[:n]))
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", " | ")
	if len(s) > 120 {
		s = s[:120] + "..."
	}
	return s
}
