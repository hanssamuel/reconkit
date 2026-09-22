package fingerprint

import (
	"crypto/tls"
	"strings"
	"testing"
)

func TestIsWeakCipher(t *testing.T) {
	tests := []struct {
		name    string
		suiteID uint16
		version uint16
		weak    bool
	}{
		{"3des is insecure", tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, tls.VersionTLS12, true},
		{"rc4 is insecure", tls.TLS_RSA_WITH_RC4_128_SHA, tls.VersionTLS12, true},
		{"ecdhe rc4 is insecure", tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA, tls.VersionTLS12, true},
		{"tls10 gcm is weak by version", tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.VersionTLS10, true},
		{"tls11 gcm is weak by version", tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.VersionTLS11, true},
		{"cbc suite is weak", tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.VersionTLS12, true},
		{"ecdhe cbc suite is weak", tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA, tls.VersionTLS12, true},
		{"gcm suite on tls12 is fine", tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.VersionTLS12, false},
		{"gcm suite on tls13 is fine", tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.VersionTLS13, false},
		{"chacha suite on tls12 is fine", tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, tls.VersionTLS12, false},
		{"ecdsa chacha suite on tls12 is fine", tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.VersionTLS12, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isWeakCipher(tt.suiteID, tt.version); got != tt.weak {
				t.Errorf("isWeakCipher(%s, %s) = %v, want %v",
					tls.CipherSuiteName(tt.suiteID), tlsVersionName(tt.version), got, tt.weak)
			}
		})
	}
}

func TestWeakCipherReason(t *testing.T) {
	tests := []struct {
		name    string
		suiteID uint16
		version uint16
		want    string // substring expected in the reason
	}{
		{"3des reason", tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, tls.VersionTLS12, "insecure suite"},
		{"rc4 reason", tls.TLS_RSA_WITH_RC4_128_SHA, tls.VersionTLS12, "insecure suite"},
		{"rsa cbc reason", tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.VersionTLS12, "insecure suite"},
		{"tls10 reason", tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.VersionTLS10, "TLS1.0"},
		{"tls11 reason", tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.VersionTLS11, "TLS1.1"},
		{"cbc reason", tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, tls.VersionTLS12, "CBC"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := weakCipherReason(tt.suiteID, tt.version)
			if got == "" {
				t.Fatalf("weakCipherReason(%s, %s) = empty, want reason containing %q",
					tls.CipherSuiteName(tt.suiteID), tlsVersionName(tt.version), tt.want)
			}
			if !strings.Contains(got, tt.want) {
				t.Errorf("weakCipherReason(%s, %s) = %q, want it to contain %q",
					tls.CipherSuiteName(tt.suiteID), tlsVersionName(tt.version), got, tt.want)
			}
		})
	}
}

func TestWeakCipherReasonEmptyForStrongSuite(t *testing.T) {
	if got := weakCipherReason(tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.VersionTLS12); got != "" {
		t.Errorf("weakCipherReason for strong suite = %q, want empty", got)
	}
}

func TestWeakReasonImpliesWeak(t *testing.T) {
	// Every suite the reason function flags must also be flagged by isWeakCipher.
	all := append([]*tls.CipherSuite{}, tls.CipherSuites()...)
	all = append(all, tls.InsecureCipherSuites()...)
	for _, cs := range all {
		for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12, tls.VersionTLS13} {
			reason := weakCipherReason(cs.ID, v)
			weak := isWeakCipher(cs.ID, v)
			if reason == "" && weak {
				t.Errorf("isWeakCipher(%s, %s) = true but reason is empty", cs.Name, tlsVersionName(v))
			}
			if reason != "" && !weak {
				t.Errorf("weakCipherReason(%s, %s) = %q but isWeakCipher = false", cs.Name, tlsVersionName(v), reason)
			}
		}
	}
}
