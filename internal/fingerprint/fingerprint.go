package fingerprint

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"time"
)

type Service struct {
	Port   int    `json:"port"`
	Kind   string `json:"kind"`   // http, https, postgres, ssh, unknown
	Detail string `json:"detail"` // status/server/cert/etc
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
			if det := tlsProbe(host, p, timeout); det != "" {
				out = append(out, Service{Port: p, Kind: "https", Detail: det})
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

func tlsProbe(host string, port int, timeout time.Duration) string {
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
		return opensslTLSProbe(host, port, timeout)
	}
	defer conn.Close()

	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return "tls (no cert)"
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
	return fmt.Sprintf("CN=%s | Issuer=%s | NotAfter=%s", cn, issuer, cert.NotAfter.Format("2006-01-02"))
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
