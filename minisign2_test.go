package minisign

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// SLH-DSA key pairs made by minisign 2.0: one with `minisign -G -W`, the other one encrypted with the passphrase "testpass".
const (
	testSLHDSAUnencryptedSK = `untrusted comment: minisign2 encrypted secret key
U0wAAEIyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA0N1fJoj/wjehpro8UPGCc4OlSbjhWFiZzRQYQIpQ1Z/EKs3L+STpxLuKLDCa2cJ1ScxTakhH4tqCVPvaGZUOyGi0c90LvDNkX7RR533sjolauZPtX1G5Rpw0LEqk1bmePi9hQIzWNpA=
`
	testSLHDSAUnencryptedPK = `untrusted comment: minisign2 public key 37C2FF88265FDDD0
U0zQ3V8miP/CN7uKLDCa2cJ1ScxTakhH4tqCVPvaGZUOyGi0c90LvDNk
`
	testSLHDSAEncryptedSK = `untrusted comment: minisign2 encrypted secret key
U0xTY0IyTH0zWhQ+FrqHlpBldtghMKTI6JRI9YsBYkk+lGuw4KoAAAACAAAAAAAAAEAAAAAAHZ9sC8tuRbojMPOGxVZljIr/crkB8D/44pCjPAn1akVuI0PW6kHpAy24xuRIQkNh//gj6qppNsQ7bdNiqHP2ugXHB0MEV70qrhw/Bk32oCcve1zVz1I9b0gLtDzXtvrfKSg1A7GtCDA=
`
	testSLHDSAEncryptedPK = `untrusted comment: minisign2 public key 02B82E60609FF00F
U0wP8J9gYC64AuwHQ6cR6e7fIqAmp4XY/Vj0pxUj9DGSMojSN/xBt/qz
`
)

func writeTestFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestVerifySLHDSA(t *testing.T) {
	for _, tc := range []struct{ name, file, publicKey string }{
		{"minisign", "testdata/minisign.minisig2", testSLHDSAEncryptedPK},
		{"minizign", "testdata/minizign.minisig2", "untrusted comment: minizign test key\nU0wBI0VniavN7yAhIiMkJSYnKCkqKywtLi+ZDOYph5KxKIRqjko6aJVM\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pk, err := DecodePublicKey(tc.publicKey)
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := os.ReadFile(tc.file)
			if err != nil {
				t.Fatal(err)
			}
			sig, err := DecodeSignature(string(encoded))
			if err != nil {
				t.Fatal(err)
			}
			for _, variant := range []string{
				strings.ReplaceAll(string(encoded), "\n", "\r\n"),
				strings.TrimSuffix(string(encoded), "\n"),
			} {
				sig, err := DecodeSignature(variant)
				if err != nil {
					t.Fatalf("%q: %v", variant, err)
				}
				if ok, err := pk.Verify([]byte("test"), sig); !ok {
					t.Fatalf("%q: %v", variant, err)
				}
			}
			msgPath := writeTestFile(t, t.TempDir(), "test", "test")
			if ok, err := pk.VerifyFromFile(msgPath, sig); !ok {
				t.Fatal(err)
			}
			if ok, _ := pk.Verify([]byte("test\n"), sig); ok {
				t.Fatal("signature accepted for another message")
			}
			sig.TrustedComment += "x"
			if ok, _ := pk.Verify([]byte("test"), sig); ok {
				t.Fatal("signature accepted with a modified trusted comment")
			}
		})
	}
}

func TestDecodeRejectsBadSLHDSAInput(t *testing.T) {
	editPayload := func(file string, edit func([]byte) []byte) string {
		lines := strings.Split(file, "\n")
		bin, err := base64.StdEncoding.DecodeString(lines[1])
		if err != nil {
			t.Fatal(err)
		}
		lines[1] = base64.StdEncoding.EncodeToString(edit(bin))
		return strings.Join(lines, "\n")
	}

	encoded, err := os.ReadFile("testdata/minisign.minisig2")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeSignature(editPayload(string(encoded), func(b []byte) []byte { return b[:len(b)-1] })); err == nil {
		t.Error("truncated signature accepted")
	}
}

func TestVerifyRejectsMismatchedAlgorithms(t *testing.T) {
	ed25519PK, err := DecodePublicKey(testUnencryptedPK)
	if err != nil {
		t.Fatal(err)
	}
	slhdsaSig, err := NewSignatureFromFile("testdata/minisign.minisig2")
	if err != nil {
		t.Fatal(err)
	}
	slhdsaSig.KeyId = ed25519PK.KeyId
	if _, err := ed25519PK.Verify([]byte("test"), slhdsaSig); err == nil || !strings.Contains(err.Error(), "SLH-DSA signature") {
		t.Fatalf("got %v, want an algorithm mismatch", err)
	}

	slhdsaPK, err := DecodePublicKey(testSLHDSAUnencryptedPK)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := DecodePrivateKey(testUnencryptedSK)
	if err != nil {
		t.Fatal(err)
	}
	ed25519Sig, err := sk.Sign([]byte("test"), SignOptions{Hashed: true})
	if err != nil {
		t.Fatal(err)
	}
	ed25519Sig.KeyId = slhdsaPK.KeyId
	if _, err := slhdsaPK.Verify([]byte("test"), ed25519Sig); err == nil || !strings.Contains(err.Error(), "Ed25519 signature") {
		t.Fatalf("got %v, want an algorithm mismatch", err)
	}
}
