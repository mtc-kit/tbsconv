package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mtc-kit/tbsconv"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

func testCertificate(t *testing.T) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	notBefore := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com"},
		NotBefore:    notBefore,
		NotAfter:     notBefore.AddDate(0, 0, 7),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func runTool(stdin []byte, args ...string) (stdout []byte, stderr string, status int) {
	var out, errOut bytes.Buffer
	status = run(args, bytes.NewReader(stdin), &out, &errOut)
	return out.Bytes(), errOut.String(), status
}

func writeFile(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "input")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func pemEncode(blockType string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
}

// contentsOctets strips the outer tag and length from a DER SEQUENCE.
func contentsOctets(t *testing.T, der []byte) []byte {
	t.Helper()
	s := cryptobyte.String(der)
	var body cryptobyte.String
	if !s.ReadASN1(&body, cbasn1.SEQUENCE) || !s.Empty() {
		t.Fatalf("not a SEQUENCE: %x", der)
	}
	return body
}

type testCase struct {
	stdin []byte
	args  []string
}

func checkOutput(t *testing.T, cases map[string]testCase, want []byte) {
	t.Helper()
	for name, c := range cases {
		got, stderr, status := runTool(c.stdin, c.args...)
		if status != 0 {
			t.Errorf("%s: exit status %d, stderr %q", name, status, stderr)
			continue
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s: output = %x, want %x", name, got, want)
		}
	}
}

// testTrustAnchorID is the trust anchor ID of the CA ID name in testMTC.
const testTrustAnchorID = "32473.1"

// testEntry returns the TBSCertificateLogEntry of a Merkle Tree Certificate.
func testEntry(t *testing.T, mtc []byte) []byte {
	t.Helper()
	entry, err := tbsconv.TBSCertificateToLoggableTBSCertificateLogEntry(mtcTBSCertificate(t, mtc), testTrustAnchorID, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return entry
}

// mtcTBSCertificate returns the tbsCertificate field of a Merkle Tree
// Certificate.
func mtcTBSCertificate(t *testing.T, mtc []byte) []byte {
	t.Helper()
	body := cryptobyte.String(contentsOctets(t, mtc))
	var tbs cryptobyte.String
	if !body.ReadASN1Element(&tbs, cbasn1.SEQUENCE) {
		t.Fatal("cannot read test tbsCertificate")
	}
	return tbs
}

func TestTBSToLoggableEntry(t *testing.T) {
	// A Merkle Tree Certificate has the signature algorithm and issuer that
	// tbs-to-loggable-entry requires.
	mtc := testMTC(t, nil)
	tbs := mtcTBSCertificate(t, mtc)
	want := testEntry(t, mtc)
	mtcPEM := pemEncode("CERTIFICATE", mtc)
	id := []string{"tbs-to-loggable-entry", "-trust-anchor-id", testTrustAnchorID}
	with := func(args ...string) []string { return append(append([]string{}, id...), args...) }
	checkOutput(t, map[string]testCase{
		"Certificate DER file":     {nil, with(writeFile(t, mtc))},
		"Certificate PEM file":     {nil, with(writeFile(t, mtcPEM))},
		"Certificate DER stdin":    {mtc, with()},
		"Certificate PEM stdin":    {mtcPEM, with("-")},
		"PEM with blank lines":     {append([]byte("\n\n"), mtcPEM...), with()},
		"TBSCertificate DER stdin": {tbs, with()},
		"TBSCertificate PEM stdin": {pemEncode("TBS CERTIFICATE", tbs), with()},
		"-trust-anchor-id=value":   {mtc, []string{"tbs-to-loggable-entry", "-trust-anchor-id=" + testTrustAnchorID}},
	}, want)
}

func TestTBSToLoggableEntryTrustAnchorID(t *testing.T) {
	mtc := testMTC(t, nil)
	cert := testCertificate(t)
	for name, c := range map[string]struct {
		stdin         []byte
		trustAnchorID string
		wantErr       string
	}{
		"other trust anchor ID":   {mtc, "32473.2", "issuer is not the CA ID name"},
		"invalid trust anchor ID": {mtc, "32473.01", "invalid trust anchor ID"},
		"classic Certificate":     {cert.Raw, testTrustAnchorID, "not id-alg-mtcProof"},
	} {
		out, stderr, status := runTool(c.stdin, "tbs-to-loggable-entry", "-trust-anchor-id", c.trustAnchorID)
		if status != 1 || len(out) != 0 || !strings.Contains(stderr, c.wantErr) {
			t.Errorf("%s: exit status %d, output %x, stderr %q; want status 1 and %q", name, status, out, stderr, c.wantErr)
		}
	}
}

func TestTBSToLoggableEntryCertificateFraming(t *testing.T) {
	cert := testCertificate(t)
	body := cryptobyte.String(contentsOctets(t, cert.Raw))
	var tbs, algorithm, signature cryptobyte.String
	if !body.ReadASN1Element(&tbs, cbasn1.SEQUENCE) ||
		!body.ReadASN1Element(&algorithm, cbasn1.SEQUENCE) ||
		!body.ReadASN1Element(&signature, cbasn1.BIT_STRING) || !body.Empty() {
		t.Fatal("cannot read test Certificate fields")
	}
	sequence := func(fields ...[]byte) []byte {
		var b cryptobyte.Builder
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			for _, field := range fields {
				b.AddBytes(field)
			}
		})
		return b.BytesOrPanic()
	}
	trailing := append(bytes.Clone(cert.Raw), 0)
	for name, input := range map[string][]byte{
		"trailing DER byte":         trailing,
		"concatenated Certificates": append(bytes.Clone(cert.Raw), cert.Raw...),
		"trailing DER in PEM":       pemEncode("CERTIFICATE", trailing),
		"missing algorithm":         sequence(tbs, signature),
		"missing signature":         sequence(tbs, algorithm),
		"wrong algorithm tag":       sequence(tbs, []byte{0x05, 0x00}, signature),
		"wrong signature tag":       sequence(tbs, algorithm, []byte{0x05, 0x00}),
		"truncated signature":       sequence(tbs, algorithm, []byte{0x03, 0x02, 0x00}),
		"extra Certificate field":   sequence(tbs, algorithm, signature, []byte{0x05, 0x00}),
	} {
		t.Run(name, func(t *testing.T) {
			out, stderr, status := runTool(input, "tbs-to-loggable-entry", "-trust-anchor-id", testTrustAnchorID)
			if status != 1 || len(out) != 0 || !strings.Contains(stderr, "malformed Certificate") {
				t.Errorf("exit status %d, output %x, stderr %q; want status 1 and malformed Certificate", status, out, stderr)
			}
		})
	}
}

func TestEntryToLintableTBS(t *testing.T) {
	entry := testEntry(t, testMTC(t, nil))
	want, err := tbsconv.TBSCertificateLogEntryToLintableTBSCertificate(entry)
	if err != nil {
		t.Fatal(err)
	}
	checkOutput(t, map[string]testCase{
		"DER file":        {nil, []string{"entry-to-lintable-tbs", writeFile(t, entry)}},
		"DER stdin":       {entry, []string{"entry-to-lintable-tbs"}},
		"PEM stdin":       {pemEncode("TBS CERTIFICATE LOG ENTRY", entry), []string{"entry-to-lintable-tbs"}},
		"contents octets": {contentsOctets(t, entry), []string{"entry-to-lintable-tbs"}},
	}, want)
}

// testMTC returns a Merkle Tree Certificate with the contents of
// testCertificate and a placeholder MTCProof. If spki is not nil, it replaces
// the subjectPublicKeyInfo.
func testMTC(t *testing.T, spki []byte) []byte {
	t.Helper()
	cert := testCertificate(t)
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1ObjectIdentifier(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 67}) // id-alg-mtcProof
	})
	mtcProof := b.BytesOrPanic()

	body := cryptobyte.String(contentsOctets(t, cert.RawTBSCertificate))
	var version, serial, signature, rest cryptobyte.String
	if !body.ReadASN1Element(&version, cbasn1.Tag(0).Constructed().ContextSpecific()) ||
		!body.ReadASN1Element(&serial, cbasn1.INTEGER) ||
		!body.ReadASN1Element(&signature, cbasn1.SEQUENCE) ||
		!body.SkipASN1(cbasn1.SEQUENCE) {
		t.Fatal("cannot read test TBSCertificate fields")
	}
	rest = body
	if spki != nil {
		var validity, subject cryptobyte.String
		if !body.ReadASN1Element(&validity, cbasn1.SEQUENCE) ||
			!body.ReadASN1Element(&subject, cbasn1.SEQUENCE) ||
			!body.SkipASN1(cbasn1.SEQUENCE) {
			t.Fatal("cannot read test TBSCertificate fields")
		}
		rest = append(append(append(append([]byte{}, validity...), subject...), spki...), body...)
	}
	// The CA ID name for trust anchor ID 32473.1.
	issuer := []byte{0x30, 0x14, 0x31, 0x12, 0x30, 0x10, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x03, 0x0d, 0x04, 0x81, 0xfd, 0x59, 0x01}
	b = cryptobyte.Builder{}
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddBytes(version)
			b.AddBytes(serial)
			b.AddBytes(mtcProof)
			b.AddBytes(issuer)
			b.AddBytes(rest)
		})
		b.AddBytes(mtcProof)
		b.AddASN1BitString([]byte{1, 2, 3})
	})
	return b.BytesOrPanic()
}

func TestMTCToLintableTBS(t *testing.T) {
	mtc := testMTC(t, nil)
	want, err := tbsconv.MTCToLintableTBSCertificate(mtc, false)
	if err != nil {
		t.Fatal(err)
	}
	mtcPEM := pemEncode("CERTIFICATE", mtc)
	checkOutput(t, map[string]testCase{
		"DER file":  {nil, []string{"mtc-to-lintable-tbs", writeFile(t, mtc)}},
		"PEM file":  {nil, []string{"mtc-to-lintable-tbs", writeFile(t, mtcPEM)}},
		"DER stdin": {mtc, []string{"mtc-to-lintable-tbs"}},
		"PEM stdin": {mtcPEM, []string{"mtc-to-lintable-tbs", "-"}},
	}, want)
}

func TestMTCToLintableTBSPreservePQC(t *testing.T) {
	// An id-ml-dsa-44 SubjectPublicKeyInfo with a placeholder key.
	spki := []byte{0x30, 0x12, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11, 0x03, 0x03, 0x00, 0x01, 0x02}
	mtc := testMTC(t, spki)
	for _, preserve := range []bool{false, true} {
		want, err := tbsconv.MTCToLintableTBSCertificate(mtc, preserve)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(want, spki) != preserve {
			t.Fatalf("MTCToLintableTBSCertificate(mtc, %t) = %x, want ML-DSA key kept = %t", preserve, want, preserve)
		}
		args := []string{"mtc-to-lintable-tbs"}
		if preserve {
			args = append(args, "-preserve-pqc")
		}
		checkOutput(t, map[string]testCase{fmt.Sprint(args): {mtc, args}}, want)
	}
}

func TestPEMOutput(t *testing.T) {
	mtc := testMTC(t, nil)
	entry := testEntry(t, mtc)
	tbs, err := tbsconv.TBSCertificateLogEntryToLintableTBSCertificate(entry)
	if err != nil {
		t.Fatal(err)
	}
	mtcTBS, err := tbsconv.MTCToLintableTBSCertificate(mtc, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		stdin     []byte
		args      []string
		blockType string
		want      []byte
	}{
		{mtc, []string{"tbs-to-loggable-entry", "-trust-anchor-id", testTrustAnchorID, "-pem"}, "TBS CERTIFICATE LOG ENTRY", entry},
		{entry, []string{"entry-to-lintable-tbs", "-pem"}, "TBS CERTIFICATE", tbs},
		{mtc, []string{"mtc-to-lintable-tbs", "-pem"}, "TBS CERTIFICATE", mtcTBS},
	} {
		out, stderr, status := runTool(c.stdin, c.args...)
		if status != 0 {
			t.Errorf("%v: exit status %d, stderr %q", c.args, status, stderr)
			continue
		}
		block, rest := pem.Decode(out)
		if block == nil || len(rest) != 0 {
			t.Errorf("%v: output is not a single PEM block: %q", c.args, out)
			continue
		}
		if block.Type != c.blockType || !bytes.Equal(block.Bytes, c.want) {
			t.Errorf("%v: got %s block %x, want %s block %x", c.args, block.Type, block.Bytes, c.blockType, c.want)
		}
	}
}

func TestUsage(t *testing.T) {
	cert := testCertificate(t)
	for _, args := range [][]string{
		nil,
		{"bogus"},
		{"entry"},
		{"-pem", "tbs-to-loggable-entry"},
		{"tbs-to-loggable-entry"},
		{"tbs-to-loggable-entry", "-pem"},
		{"tbs-to-loggable-entry", "-trust-anchor-id", ""},
		{"tbs-to-loggable-entry", "-issuer", testTrustAnchorID},
		{"tbs-to-loggable-entry", "-trust-anchor-id", testTrustAnchorID, "-bogus"},
		{"tbs-to-loggable-entry", "-trust-anchor-id", testTrustAnchorID, "a", "b"},
		{"tbs-to-loggable-entry", "-trust-anchor-id", testTrustAnchorID, "-preserve-pqc"},
		{"entry-to-lintable-tbs", "-trust-anchor-id", testTrustAnchorID},
		{"mtc-to-lintable-tbs", "-trust-anchor-id", testTrustAnchorID},
		{"mtc-to-lintable-tbs", "a", "b"},
		{"entry-to-lintable-tbs", "-preserve-pqc"},
	} {
		out, stderr, status := runTool(cert.Raw, args...)
		if status != 2 || len(out) != 0 || !strings.Contains(stderr, "Usage:") {
			t.Errorf("%q: exit status %d, output %x, stderr %q; want status 2 and usage", args, status, out, stderr)
		}
	}

	out, stderr, status := runTool(nil, "tbs-to-loggable-entry", "-h")
	if status != 0 || len(out) != 0 || !strings.Contains(stderr, "Usage:") {
		t.Errorf("-h: exit status %d, output %x, stderr %q; want status 0 and usage", status, out, stderr)
	}
}

func TestErrors(t *testing.T) {
	cert := testCertificate(t)
	mtc := testMTC(t, nil)
	entry := testEntry(t, mtc)
	loggableEntryArgs := func(args ...string) []string {
		return append([]string{"tbs-to-loggable-entry", "-trust-anchor-id", testTrustAnchorID}, args...)
	}
	for name, c := range map[string]struct {
		testCase
		wantErr string
	}{
		"missing file":                               {testCase{nil, loggableEntryArgs(filepath.Join(t.TempDir(), "missing"))}, "missing"},
		"malformed PEM":                              {testCase{[]byte("-----BEGIN CERTIFICATE-----\n!!!\n"), loggableEntryArgs()}, "standard input: malformed PEM"},
		"empty input":                                {testCase{nil, loggableEntryArgs()}, "malformed TBSCertificate: outer SEQUENCE"},
		"empty TBSCertificate":                       {testCase{[]byte{0x30, 0x00}, loggableEntryArgs()}, "malformed TBSCertificate: serialNumber"},
		"log entry to tbs-to-loggable-entry":         {testCase{entry, loggableEntryArgs()}, "malformed TBSCertificate"},
		"TBSCertificate trailing DER":                {testCase{append(bytes.Clone(mtcTBSCertificate(t, mtc)), 0), loggableEntryArgs()}, "malformed TBSCertificate: trailing data"},
		"empty log entry":                            {testCase{[]byte{0x30, 0x00}, []string{"entry-to-lintable-tbs"}}, "malformed TBSCertificateLogEntry: issuer"},
		"Certificate to entry-to-lintable-tbs":       {testCase{cert.Raw, []string{"entry-to-lintable-tbs"}}, "malformed TBSCertificateLogEntry"},
		"TBSCertificate to entry-to-lintable-tbs":    {testCase{cert.RawTBSCertificate, []string{"entry-to-lintable-tbs"}}, "malformed TBSCertificateLogEntry"},
		"classic Certificate to mtc-to-lintable-tbs": {testCase{cert.Raw, []string{"mtc-to-lintable-tbs"}}, "not id-alg-mtcProof"},
		"TBSCertificate to mtc-to-lintable-tbs":      {testCase{cert.RawTBSCertificate, []string{"mtc-to-lintable-tbs"}}, "malformed Certificate"},
		"empty input to mtc-to-lintable-tbs":         {testCase{nil, []string{"mtc-to-lintable-tbs"}}, "malformed Certificate: outer SEQUENCE"},
	} {
		out, stderr, status := runTool(c.stdin, c.args...)
		if status != 1 || len(out) != 0 || !strings.Contains(stderr, c.wantErr) {
			t.Errorf("%s: exit status %d, output %x, stderr %q; want status 1 and %q", name, status, out, stderr, c.wantErr)
		}
	}
}
