package slhdsa

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"testing"
)

type hexBytes []byte

func (b *hexBytes) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	decoded, err := hex.DecodeString(s)
	*b = decoded
	return err
}

// The SLH-DSA-SHA2-128s cases from NIST's ACVP server that use the pure interface, the only one minisign needs.
type acvpVectors struct {
	KeyGen []struct {
		TcID int      `json:"tcId"`
		Seed hexBytes `json:"seed"`
		SK   hexBytes `json:"sk"`
		PK   hexBytes `json:"pk"`
	} `json:"keyGen"`
	SigGen []struct {
		TcID                 int      `json:"tcId"`
		SK                   hexBytes `json:"sk"`
		Message              hexBytes `json:"message"`
		Context              hexBytes `json:"context"`
		AdditionalRandomness hexBytes `json:"additionalRandomness"`
		SignatureSha256      hexBytes `json:"signatureSha256"`
	} `json:"sigGen"`
	SigVer []struct {
		TcID       int      `json:"tcId"`
		Reason     string   `json:"reason"`
		PK         hexBytes `json:"pk"`
		Message    hexBytes `json:"message"`
		Context    hexBytes `json:"context"`
		Signature  hexBytes `json:"signature"`
		TestPassed bool     `json:"testPassed"`
	} `json:"sigVer"`
}

func loadVectors(t *testing.T) *acvpVectors {
	t.Helper()
	f, err := os.Open("testdata/acvp-sha2-128s.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var v acvpVectors
	if err := json.NewDecoder(zr).Decode(&v); err != nil {
		t.Fatal(err)
	}
	if len(v.KeyGen) == 0 || len(v.SigGen) == 0 || len(v.SigVer) == 0 {
		t.Fatal("a group of test vectors is missing")
	}
	return &v
}

func TestACVPKeyGen(t *testing.T) {
	t.Parallel()
	for _, tc := range loadVectors(t).KeyGen {
		sk, err := NewPrivateKey(tc.Seed)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(sk, tc.SK) || !bytes.Equal(sk[2*n:], tc.PK) {
			t.Errorf("tcId %d: wrong key pair", tc.TcID)
		}
	}
}

func TestACVPSigGen(t *testing.T) {
	ran := map[bool]bool{}
	for _, tc := range loadVectors(t).SigGen {
		randomized := len(tc.AdditionalRandomness) > 0
		if testing.Short() && ran[randomized] {
			continue
		}
		ran[randomized] = true
		t.Run(strconv.Itoa(tc.TcID), func(t *testing.T) {
			t.Parallel()
			var optRand []byte
			if randomized {
				optRand = tc.AdditionalRandomness
			}
			sig, err := Sign(tc.SK, tc.Message, tc.Context, optRand)
			if err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256(sig)
			if !bytes.Equal(digest[:], tc.SignatureSha256) {
				t.Error("wrong signature")
			}
		})
	}
	if !ran[false] || !ran[true] {
		t.Fatal("the vectors should cover both deterministic and randomized signing")
	}
}

func TestACVPSigVer(t *testing.T) {
	seen := map[bool]bool{}
	for _, tc := range loadVectors(t).SigVer {
		seen[tc.TestPassed] = true
		if Verify(tc.PK, tc.Message, tc.Context, tc.Signature) != tc.TestPassed {
			t.Errorf("tcId %d (%s): expected %v", tc.TcID, tc.Reason, tc.TestPassed)
		}
		otherContext := []byte{0}
		if len(tc.Context) > 0 {
			otherContext = tc.Context[1:]
		}
		if tc.TestPassed && Verify(tc.PK, tc.Message, otherContext, tc.Signature) {
			t.Errorf("tcId %d: signature accepted for another context", tc.TcID)
		}
	}
	if !seen[false] || !seen[true] {
		t.Fatal("the vectors should have both valid and invalid signatures")
	}
}

func TestSignRejectsBadInput(t *testing.T) {
	t.Parallel()
	sk, err := NewPrivateKey(make([]byte, SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Sign(sk, nil, make([]byte, MaxContextSize+1), nil); err == nil {
		t.Fatal("context longer than 255 bytes accepted")
	}
	if _, err := Sign(sk, nil, nil, make([]byte, RandomnessSize-1)); err == nil {
		t.Fatal("short randomness accepted")
	}
	if _, err := Sign(sk[1:], nil, nil, nil); err == nil {
		t.Fatal("short private key accepted")
	}
	if _, err := NewPrivateKey(make([]byte, SeedSize-1)); err == nil {
		t.Fatal("short seed accepted")
	}
	damaged := bytes.Clone(sk)
	damaged[PrivateKeySize-1] ^= 1
	if _, err := Sign(damaged, nil, nil, nil); err == nil {
		t.Fatal("private key with the wrong public root accepted")
	}
}

func TestOneBlockHashing(t *testing.T) {
	s := newState(make([]byte, n), nil)
	if !s.oneBlock {
		t.Fatal("the one-block shortcut is off, crypto/sha256 must have changed how it marshals its state")
	}
	// Long to short, so the shortcut has to clear the old padding.
	var adrs address
	in := bytes.Repeat([]byte{0xa5}, sha256.BlockSize-len(adrs))
	for size := len(in); size >= 0; size-- {
		if !s.oneBlockAgrees(&adrs, in[:size]) {
			t.Fatalf("the one-block shortcut and Sum disagree on %d bytes of input", size)
		}
	}
}

func BenchmarkSign(b *testing.B) {
	sk, _ := NewPrivateKey(make([]byte, SeedSize))
	msg := make([]byte, 64)
	for b.Loop() {
		if _, err := Sign(sk, msg, []byte("minisign"), nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerify(b *testing.B) {
	sk, _ := NewPrivateKey(make([]byte, SeedSize))
	msg := make([]byte, 64)
	sig, _ := Sign(sk, msg, []byte("minisign"), nil)
	for b.Loop() {
		if !Verify(sk[2*n:], msg, []byte("minisign"), sig) {
			b.Fatal("verification failed")
		}
	}
}
