package minisign

import (
	"bytes"
	"encoding/base64"
	"os"
	"os/exec"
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

func TestSignatureDefaultExtension(t *testing.T) {
	for secretKey, want := range map[string]string{testSLHDSAUnencryptedSK: ".minisig2", testUnencryptedSK: ".minisig"} {
		sk, err := DecodePrivateKey(secretKey)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := sk.Sign(nil, SignOptions{})
		if err != nil {
			t.Fatal(err)
		}
		pk := sk.PublicKey()
		got := [3]string{sk.SignatureDefaultExtension(), pk.SignatureDefaultExtension(), sig.SignatureDefaultExtension()}
		if got != [3]string{want, want, want} {
			t.Errorf("The secret key, public key and signature extensions are %q, want %q", got, want)
		}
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
	if _, err := DecodePrivateKey(editPayload(testSLHDSAUnencryptedSK, func(b []byte) []byte { b[100] ^= 1; return b })); err == nil {
		t.Error("damaged secret key accepted")
	}
	if _, err := DecodePublicKey(editPayload(testSLHDSAUnencryptedPK, func(b []byte) []byte { b[0] = 'X'; return b })); err == nil {
		t.Error("public key with an unknown algorithm accepted")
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

func TestDecryptSLHDSAKey(t *testing.T) {
	t.Parallel()
	sk, err := DecodePrivateKey(testSLHDSAEncryptedSK)
	if err != nil {
		t.Fatal(err)
	}
	if err := sk.Decrypt(testEncryptedPassphrase); err != nil {
		t.Fatal(err)
	}
	pk, err := DecodePublicKey(testSLHDSAEncryptedPK)
	if err != nil {
		t.Fatal(err)
	}
	if sk.PublicKey() != pk {
		t.Fatal("derived public key does not match")
	}
}

func TestSignFileSLHDSA(t *testing.T) {
	t.Parallel()
	sk, err := DecodePrivateKey(testSLHDSAUnencryptedSK)
	if err != nil {
		t.Fatal(err)
	}
	data := strings.Repeat("the quick brown fox\n", 4096)
	// The default trusted comment has the file name in it, which can be any UTF-8.
	sig, err := sk.SignFile(writeTestFile(t, t.TempDir(), "renard-ö.txt", data), SignOptions{})
	if err != nil {
		t.Fatal(err)
	}

	encoded := string(sig.Encode())
	lines := strings.Split(encoded, "\n")
	if len(lines) != 4 || lines[3] != "" {
		t.Fatalf("got %q, want three lines", encoded)
	}
	if want := "untrusted comment: signature from minisign2 secret key"; lines[0] != want {
		t.Errorf("untrusted comment = %q, want %q", lines[0], want)
	}
	if !strings.HasSuffix(lines[2], "\tfile:renard-ö.txt\thashed") {
		t.Errorf("trusted comment = %q, want the file name and hashed", lines[2])
	}

	parsed, err := DecodeSignature(encoded)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := DecodePublicKey(testSLHDSAUnencryptedPK)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := pk.Verify([]byte(data), parsed); !ok {
		t.Fatal(err)
	}
}

func TestInteropSLHDSACLI(t *testing.T) {
	t.Parallel()
	type cli struct{ name, bin, sigFlag string }
	var clis []cli
	for _, c := range []cli{{name: "minisign", sigFlag: "-x"}, {name: "minizign", sigFlag: "-o"}} {
		bin, err := exec.LookPath(c.name)
		if err != nil {
			t.Logf("%s isn't installed", c.name)
			continue
		}
		if usage, _ := exec.Command(bin, "-h").CombinedOutput(); !bytes.Contains(usage, []byte("SLH-DSA")) {
			t.Logf("%s is too old to support SLH-DSA", c.name)
			continue
		}
		c.bin = bin
		clis = append(clis, c)
	}
	if len(clis) == 0 {
		t.Skip("no command-line tool to test with")
	}

	dir := t.TempDir()
	sk, err := DecodePrivateKey(testSLHDSAUnencryptedSK)
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.PublicKey()
	skPath := writeTestFile(t, dir, "minisign2.key", testSLHDSAUnencryptedSK)
	pkPath := writeTestFile(t, dir, "minisign2.pub", testSLHDSAUnencryptedPK)

	// Non-ASCII text and the longest comments we accept must be readable, even with CRLF line endings.
	msgPath := writeTestFile(t, dir, "from-gö.txt", "signed by go-minisign")
	sig, err := sk.SignFile(msgPath, SignOptions{
		UntrustedComment: strings.Repeat("u", untrustedCommentMaxLen),
		TrustedComment:   strings.Repeat("ö", trustedCommentMaxLen/2),
	})
	if err != nil {
		t.Fatal(err)
	}
	sigPath := writeTestFile(t, dir, "from-gö.txt.minisig2", strings.ReplaceAll(string(sig.Encode()), "\n", "\r\n"))

	for _, c := range clis {
		t.Run(c.name, func(t *testing.T) {
			run := func(args ...string) {
				t.Helper()
				if out, err := exec.Command(c.bin, args...).CombinedOutput(); err != nil {
					t.Fatalf("%s %s: %v\n%s", c.name, strings.Join(args, " "), err, out)
				}
			}
			run("-V", "-p", pkPath, "-m", msgPath, c.sigFlag, sigPath)

			cliMsgPath := writeTestFile(t, dir, "from-"+c.name+".txt", "signed by "+c.name)
			cliSigPath := cliMsgPath + ".minisig2"
			run("-S", "-s", skPath, "-m", cliMsgPath, c.sigFlag, cliSigPath, "-t", "from "+c.name)
			cliSig, err := NewSignatureFromFile(cliSigPath)
			if err != nil {
				t.Fatal(err)
			}
			if ok, err := pk.VerifyFromFile(cliMsgPath, cliSig); !ok {
				t.Fatal(err)
			}
			if want := "trusted comment: from " + c.name; cliSig.TrustedComment != want {
				t.Fatalf("trusted comment = %q, want %q", cliSig.TrustedComment, want)
			}
		})
	}
}
