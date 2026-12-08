package sevsnp

// Case list of December 7, 2026, group b: the verifier's half of the
// hardware rows B-sevsnp-10 and B-sevsnp-12, on the genuine Milan report
// in testdata (helpers prefixed cbv).

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

// cbvSplitChain returns the PEM blocks of the chain file in order.
func cbvSplitChain(t *testing.T, chain []byte) [][]byte {
	t.Helper()
	var out [][]byte
	rest := chain
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		out = append(out, pem.EncodeToMemory(block))
	}
	if len(out) != 2 {
		t.Fatalf("the genuine chain holds %d certificates, want 2", len(out))
	}
	return out
}

// cbvSelfSignedPEM is a certificate that is not AMD's: a stand-in for any
// intermediate other than the pinned SEV-VLEK-Milan, such as the ASK that
// signs VCEK certificates.
func cbvSelfSignedPEM(t *testing.T, cn string) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Unix(0, 0), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// B-sevsnp-10: an intermediate that is not the pinned VLEK intermediate,
// including one standing in for the ASK that signs VCEK reports, is refused.
// (The spec's ASK pin for VCEK is not built; only VLEK is accepted.)
func TestCaseB_Sevsnp10_OnlyThePinnedVLEKIntermediate(t *testing.T) {
	report, vlek, chain := loadGolden(t)
	expected, _ := hex.DecodeString(goldenReportDataHex)
	if _, err := Verify(report, vlek, chain, expected); err != nil {
		t.Fatalf("control: the genuine report verifies: %v", err)
	}
	parts := cbvSplitChain(t, chain)
	for name, intermediate := range map[string][]byte{
		"ASK stand-in":         cbvSelfSignedPEM(t, "SEV-Milan"),
		"leaf as intermediate": vlek,
	} {
		swapped := append(append([]byte(nil), intermediate...), parts[1]...)
		_, err := Verify(report, vlek, swapped, expected)
		if err == nil || !strings.Contains(err.Error(), "is not pinned SEV-VLEK-Milan") {
			t.Errorf("%s: %v, want the intermediate refused as not pinned", name, err)
		}
	}
	// A report flagged as VCEK-signed, with the genuine VLEK chain, is not
	// accepted either (its signature no longer verifies).
	vcek := append([]byte(nil), report...)
	flags := binary.LittleEndian.Uint32(vcek[0x48:]) &^ (0x7 << 2)
	binary.LittleEndian.PutUint32(vcek[0x48:], flags)
	if _, err := Verify(vcek, vlek, chain, expected); err == nil {
		t.Error("a VCEK-flagged report verified against the VLEK chain")
	}
}

// B-sevsnp-12: a report of the wrong length, a signature algorithm other
// than 1, or an unknown signing key type is refused. (Version below 2 is
// checked by the server only.)
func TestCaseB_Sevsnp12_ReportShapeRefusals(t *testing.T) {
	report, vlek, chain := loadGolden(t)
	expected, _ := hex.DecodeString(goldenReportDataHex)
	cases := map[string]struct {
		raw  []byte
		want string
	}{
		"one byte short": {report[:len(report)-1], "report length 1183, want 1184"},
		"one byte long":  {append(append([]byte(nil), report...), 0), "report length 1185, want 1184"},
	}
	algo := append([]byte(nil), report...)
	binary.LittleEndian.PutUint32(algo[0x34:], 2)
	cases["signature algorithm 2"] = struct {
		raw  []byte
		want string
	}{algo, "unsupported signature algorithm 2"}
	for kt := uint32(2); kt <= 7; kt++ {
		r := append([]byte(nil), report...)
		flags := binary.LittleEndian.Uint32(r[0x48:])&^(0x7<<2) | kt<<2
		binary.LittleEndian.PutUint32(r[0x48:], flags)
		cases["signing key type "+string(rune('0'+kt))] = struct {
			raw  []byte
			want string
		}{r, "unknown signing key type"}
	}
	for name, c := range cases {
		_, err := Verify(c.raw, vlek, chain, expected)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}
