package tbsconv

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// logEntryFields holds the DER encoding of each field of a TBSCertificateLogEntry.
type logEntryFields struct {
	version, issuer, validity, subject, spkiAlgorithm, spkiHash, trailer []byte
}

func parseLogEntry(t testing.TB, der []byte) logEntryFields {
	t.Helper()
	input := cryptobyte.String(der)
	var body, version, issuer, validity, subject, alg cryptobyte.String
	var hash []byte
	if !input.ReadASN1(&body, cbasn1.SEQUENCE) || !input.Empty() ||
		!readOptionalElement(&body, &version, tagVersion) ||
		!body.ReadASN1Element(&issuer, cbasn1.SEQUENCE) ||
		!body.ReadASN1Element(&validity, cbasn1.SEQUENCE) ||
		!body.ReadASN1Element(&subject, cbasn1.SEQUENCE) ||
		!body.ReadASN1Element(&alg, cbasn1.SEQUENCE) ||
		!body.ReadASN1Bytes(&hash, cbasn1.OCTET_STRING) {
		t.Fatalf("cannot parse TBSCertificateLogEntry %x", der)
	}
	return logEntryFields{version, issuer, validity, subject, alg, hash, body}
}

// newTestCertificate returns a certificate whose subject key (P-256) differs
// from the dummy one (P-384).
func newTestCertificate(t testing.TB) *x509.Certificate {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	notBefore := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	ca := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{Country: []string{"US"}, Organization: []string{"Test"}, CommonName: "Test CA"},
		NotBefore:             notBefore,
		NotAfter:              notBefore.AddDate(1, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	leaf := &x509.Certificate{
		SerialNumber: new(big.Int).Lsh(big.NewInt(1), 100),
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com", "www.example.com"},
		NotBefore:    notBefore,
		NotAfter:     notBefore.AddDate(0, 0, 7),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// parseTBSCertificate wraps tbs in a Certificate with a bogus signature so
// that it can be parsed by crypto/x509.
func parseTBSCertificate(t *testing.T, tbs []byte) *x509.Certificate {
	t.Helper()
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddBytes(tbs)
		b.AddBytes(dummySignatureAlgorithm)
		b.AddASN1BitString([]byte{0})
	})
	cert, err := x509.ParseCertificate(b.BytesOrPanic())
	if err != nil {
		t.Fatalf("cannot parse converted TBSCertificate: %v", err)
	}
	return cert
}

func TestCAIDNameKnownAnswer(t *testing.T) {
	// The draft gives the CA ID name for 32473.1 as
	// 1.3.6.1.5.5.7.25.3=#0d0481fd5901 in RFC 4514 syntax.
	want, _ := hex.DecodeString("3014" + "3112" + "3010" + "06082b06010505071903" + "0d0481fd5901")
	if got := testCAIDName(t); !bytes.Equal(got, want) {
		t.Errorf("CA ID name for 32473.1 = %x, want %x", got, want)
	}
}

// parseCAIDName returns the RELATIVE-OID contents octets of a CA ID name.
func parseCAIDName(t testing.TB, name []byte) []byte {
	t.Helper()
	s := cryptobyte.String(name)
	var rdns, rdn, attribute cryptobyte.String
	var oid asn1.ObjectIdentifier
	var value []byte
	if !s.ReadASN1(&rdns, cbasn1.SEQUENCE) || !s.Empty() ||
		!rdns.ReadASN1(&rdn, cbasn1.SET) || !rdns.Empty() ||
		!rdn.ReadASN1(&attribute, cbasn1.SEQUENCE) || !rdn.Empty() ||
		!attribute.ReadASN1ObjectIdentifier(&oid) || !oid.Equal(oidTrustAnchorID) ||
		!attribute.ReadASN1Bytes(&value, tagRelativeOID) || !attribute.Empty() {
		t.Fatalf("%x is not a CA ID name", name)
	}
	return value
}

func TestCAIDName(t *testing.T) {
	for id, want := range map[string]string{
		"0":                    "00",
		"127":                  "7f",
		"128":                  "8100",
		"32473.1":              "81fd5901",
		"1.2.3":                "010203",
		"18446744073709551615": "81ffffffffffffffff7f",
	} {
		name, err := caIDName(id)
		if err != nil {
			t.Errorf("caIDName(%q): %v", id, err)
			continue
		}
		if got := hex.EncodeToString(parseCAIDName(t, name)); got != want {
			t.Errorf("caIDName(%q) RELATIVE-OID = %s, want %s", id, got, want)
		}
	}

	for _, id := range []string{"", ".", "1.", ".1", "1..2", "01", "1.02", "a", "-1", "+1", " 1", "18446744073709551616"} {
		if name, err := caIDName(id); err == nil {
			t.Errorf("caIDName(%q) = %x, want error", id, name)
		}
	}
}

func TestDummyTBSCertificateIssuer(t *testing.T) {
	var name pkix.RDNSequence
	if _, err := asn1.Unmarshal(dummyTBSCertificateIssuer, &name); err != nil {
		t.Fatal(err)
	}
	if got, want := name.String(), "CN=Dummy Merkle Tree CA,O=Dummy Organization,C=XX"; got != want {
		t.Errorf("dummy TBSCertificate issuer = %q, want %q", got, want)
	}
	for _, rdn := range name {
		if len(rdn) != 1 {
			t.Errorf("RDN %v has %d attributes, want 1", rdn, len(rdn))
		}
	}
}

const testTrustAnchorID = "32473.1"

// testCAIDName returns the CA ID name for testTrustAnchorID.
func testCAIDName(t testing.TB) []byte {
	t.Helper()
	name, err := caIDName(testTrustAnchorID)
	if err != nil {
		t.Fatal(err)
	}
	return name
}

// loggableTBSCertificate returns tbs with its signature algorithm replaced by
// id-alg-mtcProof and its issuer by the CA ID name for trustAnchorID, as a
// Merkle Tree CA's issuance software builds it.
func loggableTBSCertificate(t testing.TB, tbs []byte, trustAnchorID string) []byte {
	t.Helper()
	issuer, err := caIDName(trustAnchorID)
	if err != nil {
		t.Fatal(err)
	}
	fields := elements(t, tbs)
	i := 1 // serialNumber, unless the version is omitted.
	if len(fields) > 0 && cbasn1.Tag(fields[0][0]) == tagVersion {
		i = 2
	}
	if len(fields) < i+2 {
		t.Fatalf("%x has too few fields", tbs)
	}
	fields[i], fields[i+1] = mtcProofAlgorithm, issuer
	return sequence(fields...)
}

// loggableEntry is TBSCertificateToLoggableTBSCertificateLogEntry for
// testTrustAnchorID.
func loggableEntry(tbs []byte) ([]byte, error) {
	return TBSCertificateToLoggableTBSCertificateLogEntry(tbs, testTrustAnchorID, crypto.SHA256)
}

// testLogEntry returns the log entry of the TBSCertificate of a new test
// certificate.
func testLogEntry(t testing.TB) []byte {
	t.Helper()
	entry, err := loggableEntry(loggableTBSCertificate(t, newTestCertificate(t).RawTBSCertificate, testTrustAnchorID))
	if err != nil {
		t.Fatal(err)
	}
	return entry
}

func TestTBSCertificateToLoggableTBSCertificateLogEntry(t *testing.T) {
	cert := newTestCertificate(t)
	tbs := loggableTBSCertificate(t, cert.RawTBSCertificate, testTrustAnchorID)
	entry, err := TBSCertificateToLoggableTBSCertificateLogEntry(tbs, testTrustAnchorID, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	got := parseLogEntry(t, entry)

	fields := elements(t, tbs)
	spkiAlgorithm := elements(t, fields[6])[0]
	wantHash := sha256.Sum256(fields[6])
	for _, c := range []struct {
		field     string
		got, want []byte
	}{
		{"version", got.version, fields[0]},
		{"issuer", got.issuer, fields[3]},
		{"validity", got.validity, fields[4]},
		{"subject", got.subject, cert.RawSubject},
		{"subjectPublicKeyAlgorithm", got.spkiAlgorithm, spkiAlgorithm},
		{"subjectPublicKeyInfoHash", got.spkiHash, wantHash[:]},
		{"trailer", got.trailer, fields[7]},
	} {
		if !bytes.Equal(c.got, c.want) {
			t.Errorf("%s = %x, want %x", c.field, c.got, c.want)
		}
	}
}

func TestTBSCertificateToLoggableTBSCertificateLogEntryErrors(t *testing.T) {
	cert := newTestCertificate(t)
	tbs := loggableTBSCertificate(t, cert.RawTBSCertificate, testTrustAnchorID)
	fields := elements(t, tbs)
	for _, tc := range []struct {
		name          string
		tbs           []byte
		trustAnchorID string
		hash          crypto.Hash
		wantErr       error
	}{
		{"other trust anchor ID", tbs, "32473.2", crypto.SHA256, errIssuerMismatch},
		{"longer trust anchor ID", tbs, testTrustAnchorID + ".1", crypto.SHA256, errIssuerMismatch},
		{"classic issuer", splice(fields, 3, cert.RawIssuer), testTrustAnchorID, crypto.SHA256, errIssuerMismatch},
		{"classic signature algorithm", splice(fields, 2, dummySignatureAlgorithm), testTrustAnchorID, crypto.SHA256, errNotMTC},
		{"classic TBSCertificate", cert.RawTBSCertificate, testTrustAnchorID, crypto.SHA256, errNotMTC},
		{"SHA-384", tbs, testTrustAnchorID, crypto.SHA384, errUnsupportedHash},
		{"no hash", tbs, testTrustAnchorID, 0, errUnsupportedHash},
		{"malformed TBSCertificate", tbs[:len(tbs)-1], testTrustAnchorID, crypto.SHA256, errMalformedTBSCertificate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if entry, err := TBSCertificateToLoggableTBSCertificateLogEntry(tc.tbs, tc.trustAnchorID, tc.hash); !errors.Is(err, tc.wantErr) {
				t.Errorf("TBSCertificateToLoggableTBSCertificateLogEntry = %x, %v; want error %v", entry, err, tc.wantErr)
			}
		})
	}

	if _, err := TBSCertificateToLoggableTBSCertificateLogEntry(tbs, "32473.01", crypto.SHA256); err == nil || !strings.Contains(err.Error(), "invalid trust anchor ID") {
		t.Errorf("TBSCertificateToLoggableTBSCertificateLogEntry with an invalid trust anchor ID: error = %v, want an invalid trust anchor ID error", err)
	}
}

func TestTBSCertificateLogEntryToLintableTBSCertificate(t *testing.T) {
	orig := newTestCertificate(t)
	entry, err := loggableEntry(loggableTBSCertificate(t, orig.RawTBSCertificate, testTrustAnchorID))
	if err != nil {
		t.Fatal(err)
	}
	tbs, err := TBSCertificateLogEntryToLintableTBSCertificate(entry)
	if err != nil {
		t.Fatal(err)
	}
	cert := parseTBSCertificate(t, tbs)

	if cert.Version != 3 {
		t.Errorf("version = %d, want 3", cert.Version)
	}
	if cert.SerialNumber.Sign() <= 0 || len(cert.SerialNumber.Bytes()) != 16 {
		t.Errorf("serial number = %x, want a positive 16-octet value", cert.SerialNumber)
	}
	if cert.SignatureAlgorithm != x509.ECDSAWithSHA384 {
		t.Errorf("signature algorithm = %v, want %v", cert.SignatureAlgorithm, x509.ECDSAWithSHA384)
	}
	if !bytes.Equal(cert.RawIssuer, dummyTBSCertificateIssuer) {
		t.Errorf("issuer = %v, want the dummy issuer", cert.Issuer)
	}
	if !bytes.Equal(cert.RawSubject, orig.RawSubject) {
		t.Errorf("subject = %v, want %v", cert.Subject, orig.Subject)
	}
	if !cert.NotBefore.Equal(orig.NotBefore) || !cert.NotAfter.Equal(orig.NotAfter) {
		t.Errorf("validity = [%v, %v], want [%v, %v]", cert.NotBefore, cert.NotAfter, orig.NotBefore, orig.NotAfter)
	}
	if !reflect.DeepEqual(cert.Extensions, orig.Extensions) {
		t.Errorf("extensions = %v, want %v", cert.Extensions, orig.Extensions)
	}
	if !bytes.Equal(cert.RawSubjectPublicKeyInfo, dummyECDSASubjectPublicKeyInfo) {
		t.Errorf("subjectPublicKeyInfo = %x, want the dummy ECDSA key", cert.RawSubjectPublicKeyInfo)
	}
}

func TestDummySubjectPublicKeyInfo(t *testing.T) {
	_, entry := testElements(t)
	algorithm := func(oid asn1.ObjectIdentifier, params ...[]byte) []byte {
		var b cryptobyte.Builder
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1ObjectIdentifier(oid)
			for _, p := range params {
				b.AddBytes(p)
			}
		})
		return b.BytesOrPanic()
	}
	tests := []struct {
		name      string
		algorithm []byte
		wantRSA   bool
	}{
		{"id-ecPublicKey", entry[4], false},
		{"rsaEncryption", algorithm(oidRSAEncryption, testNull), true},
		{"id-RSASSA-PSS", algorithm(oidRSASSAPSS), true},
		{"id-Ed25519", algorithm(asn1.ObjectIdentifier{1, 3, 101, 112}), false},
		{"id-ml-dsa-65", algorithm(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}), false},
		{"no algorithm OID", sequence(testNull), false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			tbs, err := TBSCertificateLogEntryToLintableTBSCertificate(splice(entry, 4, test.algorithm))
			if err != nil {
				t.Fatal(err)
			}
			cert := parseTBSCertificate(t, tbs)
			if test.wantRSA {
				pub, ok := cert.PublicKey.(*rsa.PublicKey)
				if !ok || pub.N.BitLen() != 2048 || pub.E != 65537 {
					t.Fatalf("public key = %T, want a 2048-bit *rsa.PublicKey with exponent 65537", cert.PublicKey)
				}
				if !bytes.Equal(cert.RawSubjectPublicKeyInfo, dummyRSASubjectPublicKeyInfo) {
					t.Errorf("subjectPublicKeyInfo = %x, want the dummy RSA key", cert.RawSubjectPublicKeyInfo)
				}
			} else {
				pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
				if !ok || pub.Curve != elliptic.P384() {
					t.Fatalf("public key = %T, want a P-384 *ecdsa.PublicKey", cert.PublicKey)
				}
				if !bytes.Equal(cert.RawSubjectPublicKeyInfo, dummyECDSASubjectPublicKeyInfo) {
					t.Errorf("subjectPublicKeyInfo = %x, want the dummy ECDSA key", cert.RawSubjectPublicKeyInfo)
				}
			}
		})
	}
}

func TestRoundTrip(t *testing.T) {
	entry := testLogEntry(t)
	tbs, err := TBSCertificateLogEntryToLintableTBSCertificate(entry)
	if err != nil {
		t.Fatal(err)
	}
	// The dummy signature algorithm and issuer must be replaced, as the
	// issuance software of the Merkle Tree CA would set them.
	entry2, err := loggableEntry(loggableTBSCertificate(t, tbs, testTrustAnchorID))
	if err != nil {
		t.Fatal(err)
	}
	tbs2, err := TBSCertificateLogEntryToLintableTBSCertificate(entry2)
	if err != nil {
		t.Fatal(err)
	}

	// Only the public key information is lost, as it is replaced by the dummy key.
	got, want := parseLogEntry(t, entry2), parseLogEntry(t, entry)
	got.spkiAlgorithm, got.spkiHash = nil, nil
	want.spkiAlgorithm, want.spkiHash = nil, nil
	if !reflect.DeepEqual(got, want) {
		t.Errorf("round trip changed the log entry:\n got %x\nwant %x", entry2, entry)
	}
	// From then on, conversions are stable.
	entry3, err := loggableEntry(loggableTBSCertificate(t, tbs2, testTrustAnchorID))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(entry3, entry2) {
		t.Errorf("second round trip changed the log entry:\n got %x\nwant %x", entry3, entry2)
	}
}

func TestOptionalFields(t *testing.T) {
	// A v1 log entry with an empty subject and no optional fields.
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddBytes(testCAIDName(t))
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1UTCTime(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
			b.AddASN1GeneralizedTime(time.Date(2050, 1, 1, 0, 0, 0, 0, time.UTC))
		})
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {}) // empty subject
		b.AddBytes(dummySignatureAlgorithm)
		b.AddASN1OctetString(make([]byte, 32))
	})
	entry := b.BytesOrPanic()

	tbs, err := TBSCertificateLogEntryToLintableTBSCertificate(entry)
	if err != nil {
		t.Fatal(err)
	}
	entry2, err := loggableEntry(loggableTBSCertificate(t, tbs, testTrustAnchorID))
	if err != nil {
		t.Fatal(err)
	}
	got, want := parseLogEntry(t, entry2), parseLogEntry(t, entry)
	if got.version != nil {
		t.Errorf("version = %x, want it omitted", got.version)
	}
	if !bytes.Equal(got.validity, want.validity) || !bytes.Equal(got.subject, want.subject) || !bytes.Equal(got.trailer, want.trailer) {
		t.Errorf("round trip changed the log entry:\n got %x\nwant %x", entry2, entry)
	}
}

func TestDeterministic(t *testing.T) {
	tbs := loggableTBSCertificate(t, newTestCertificate(t).RawTBSCertificate, testTrustAnchorID)
	entry1, _ := loggableEntry(tbs)
	entry2, _ := loggableEntry(tbs)
	if !bytes.Equal(entry1, entry2) {
		t.Error("TBSCertificateToLoggableTBSCertificateLogEntry is not deterministic")
	}
	tbs1, _ := TBSCertificateLogEntryToLintableTBSCertificate(entry1)
	tbs2, _ := TBSCertificateLogEntryToLintableTBSCertificate(entry1)
	if !bytes.Equal(tbs1, tbs2) {
		t.Error("TBSCertificateLogEntryToLintableTBSCertificate is not deterministic")
	}

	tbs3, _ := TBSCertificateLogEntryToLintableTBSCertificate(testLogEntry(t))
	if parseTBSCertificate(t, tbs1).SerialNumber.Cmp(parseTBSCertificate(t, tbs3).SerialNumber) == 0 {
		t.Error("distinct log entries got the same serial number")
	}
}

func TestMalformed(t *testing.T) {
	tbs := loggableTBSCertificate(t, newTestCertificate(t).RawTBSCertificate, testTrustAnchorID)
	entry, err := loggableEntry(tbs)
	if err != nil {
		t.Fatal(err)
	}

	for name, input := range map[string][]byte{
		"empty":          nil,
		"truncated":      tbs[:len(tbs)-1],
		"trailing data":  append(append([]byte{}, tbs...), 0),
		"not a SEQUENCE": append([]byte{0x31}, tbs[1:]...),
		"log entry":      entry,
	} {
		if _, err := loggableEntry(input); err == nil {
			t.Errorf("TBSCertificateToLoggableTBSCertificateLogEntry(%s) succeeded, want error", name)
		}
	}
	for name, input := range map[string][]byte{
		"empty":          nil,
		"truncated":      entry[:len(entry)-1],
		"trailing data":  append(append([]byte{}, entry...), 0),
		"not a SEQUENCE": append([]byte{0x31}, entry[1:]...),
		"TBSCertificate": tbs,
	} {
		if _, err := TBSCertificateLogEntryToLintableTBSCertificate(input); err == nil {
			t.Errorf("TBSCertificateLogEntryToLintableTBSCertificate(%s) succeeded, want error", name)
		}
	}
}

// elements returns the DER elements inside a SEQUENCE.
func elements(t testing.TB, der []byte) [][]byte {
	t.Helper()
	s := cryptobyte.String(der)
	var body cryptobyte.String
	if !s.ReadASN1(&body, cbasn1.SEQUENCE) || !s.Empty() {
		t.Fatalf("%x is not a SEQUENCE", der)
	}
	var elems [][]byte
	for !body.Empty() {
		var elem cryptobyte.String
		var tag cbasn1.Tag
		if !body.ReadAnyASN1Element(&elem, &tag) {
			t.Fatalf("cannot parse the elements of %x", der)
		}
		elems = append(elems, elem)
	}
	return elems
}

// sequence returns a SEQUENCE holding the given DER elements.
func sequence(elems ...[]byte) []byte {
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		for _, elem := range elems {
			b.AddBytes(elem)
		}
	})
	return b.BytesOrPanic()
}

// splice returns a SEQUENCE of elems with elems[i] replaced by replacements.
func splice(elems [][]byte, i int, replacements ...[]byte) []byte {
	var out [][]byte
	out = append(out, elems[:i]...)
	out = append(out, replacements...)
	return sequence(append(out, elems[i+1:]...)...)
}

var (
	testNull            = []byte{0x05, 0x00}
	testIssuerUniqueID  = []byte{0x81, 0x02, 0x00, 0x01}
	testSubjectUniqueID = []byte{0x82, 0x02, 0x00, 0x02}
)

// testElements returns the elements of a test TBSCertificate (version,
// serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo,
// extensions) and of its log entry (version, issuer, validity, subject,
// subjectPublicKeyAlgorithm, subjectPublicKeyInfoHash, extensions).
func testElements(t *testing.T) (tbs, entry [][]byte) {
	t.Helper()
	tbsDER := loggableTBSCertificate(t, newTestCertificate(t).RawTBSCertificate, testTrustAnchorID)
	der, err := loggableEntry(tbsDER)
	if err != nil {
		t.Fatal(err)
	}
	tbs, entry = elements(t, tbsDER), elements(t, der)
	if len(tbs) != 8 || len(entry) != 7 {
		t.Fatalf("test structures have %d and %d elements, want 8 and 7", len(tbs), len(entry))
	}
	return tbs, entry
}

func TestVersion(t *testing.T) {
	tbs, entry := testElements(t)
	conversions := []struct {
		name    string
		base    [][]byte
		convert func([]byte) ([]byte, error)
	}{
		{"TBSCertificate", tbs[:7], loggableEntry},
		{"TBSCertificateLogEntry", entry[:6], TBSCertificateLogEntryToLintableTBSCertificate},
	}
	cases := []struct {
		name    string
		version []byte
		valid   bool
	}{
		{"omitted v1", nil, true},
		{"v2", []byte{0xa0, 0x03, 0x02, 0x01, 0x01}, true},
		{"v3", []byte{0xa0, 0x03, 0x02, 0x01, 0x02}, true},
		{"explicit default v1", []byte{0xa0, 0x03, 0x02, 0x01, 0x00}, false},
		{"v4", []byte{0xa0, 0x03, 0x02, 0x01, 0x03}, false},
		{"negative", []byte{0xa0, 0x03, 0x02, 0x01, 0xff}, false},
		{"empty wrapper", []byte{0xa0, 0x00}, false},
		{"truncated wrapper", []byte{0xa0, 0x03, 0x02, 0x01}, false},
		{"nonminimal wrapper length", []byte{0xa0, 0x81, 0x03, 0x02, 0x01, 0x02}, false},
		{"empty integer", []byte{0xa0, 0x02, 0x02, 0x00}, false},
		{"wrong inner tag", []byte{0xa0, 0x02, 0x05, 0x00}, false},
		{"nonminimal integer", []byte{0xa0, 0x04, 0x02, 0x02, 0x00, 0x01}, false},
		{"trailing element", []byte{0xa0, 0x05, 0x02, 0x01, 0x02, 0x05, 0x00}, false},
	}
	for _, conversion := range conversions {
		for _, tc := range cases {
			t.Run(conversion.name+"/"+tc.name, func(t *testing.T) {
				input := splice(conversion.base, 0, tc.version)
				output, err := conversion.convert(input)
				if !tc.valid {
					if err == nil {
						t.Fatal("invalid version accepted")
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				s := cryptobyte.String(output)
				var body, version cryptobyte.String
				if !s.ReadASN1(&body, cbasn1.SEQUENCE) ||
					!readOptionalElement(&body, &version, tagVersion) {
					t.Fatal("cannot read output version")
				}
				if !bytes.Equal(version, tc.version) {
					t.Errorf("version = %x, want %x", version, tc.version)
				}
			})
		}
	}
}

func TestMalformedFields(t *testing.T) {
	tbs, entry := testElements(t)
	spki := elements(t, tbs[6])
	ext := tbs[7]
	primitiveExt := append([]byte{0x83}, ext[1:]...)

	for name, input := range map[string][]byte{
		"version not EXPLICIT":                    splice(tbs, 0, []byte{0x02, 0x01, 0x02}),
		"missing serialNumber":                    splice(tbs, 1),
		"issuer not a SEQUENCE":                   splice(tbs, 3, testNull),
		"missing subjectPublicKeyInfo":            splice(tbs, 6),
		"subjectPublicKeyInfo not a SEQUENCE":     splice(tbs, 6, testNull),
		"subjectPublicKeyInfo without key":        splice(tbs, 6, sequence(spki[0])),
		"subjectPublicKeyInfo key not BIT STRING": splice(tbs, 6, sequence(spki[0], testNull)),
		"subjectPublicKeyInfo with trailing data": splice(tbs, 6, sequence(spki[0], spki[1], testNull)),
		"unique IDs out of order":                 splice(tbs, 7, testSubjectUniqueID, testIssuerUniqueID, ext),
		"extensions before issuerUniqueID":        splice(tbs, 7, ext, testIssuerUniqueID),
		"duplicate extensions":                    splice(tbs, 7, ext, ext),
		"primitive extensions":                    splice(tbs, 7, primitiveExt),
		"unknown trailing field":                  splice(tbs, 7, ext, testNull),
		"truncated issuerUniqueID":                splice(tbs, 7, []byte{0x81, 0x05, 0x00}),
	} {
		if _, err := loggableEntry(input); err == nil {
			t.Errorf("TBSCertificateToLoggableTBSCertificateLogEntry(%s) succeeded, want error", name)
		}
	}

	for name, input := range map[string][]byte{
		"missing issuer":                       splice(entry, 1),
		"missing subjectPublicKeyAlgorithm":    splice(entry, 4),
		"missing subjectPublicKeyInfoHash":     splice(entry, 5),
		"hash not an OCTET STRING":             splice(entry, 5, []byte{0x03, 0x01, 0x00}),
		"unique IDs out of order":              splice(entry, 6, testSubjectUniqueID, testIssuerUniqueID, ext),
		"extensions before issuerUniqueID":     splice(entry, 6, ext, testIssuerUniqueID),
		"duplicate extensions":                 splice(entry, 6, ext, ext),
		"primitive extensions":                 splice(entry, 6, primitiveExt),
		"unknown trailing field":               splice(entry, 6, ext, testNull),
		"truncated issuerUniqueID":             splice(entry, 6, []byte{0x81, 0x05, 0x00}),
		"subjectPublicKeyInfo instead of hash": splice(entry, 5, tbs[6]),
	} {
		if _, err := TBSCertificateLogEntryToLintableTBSCertificate(input); err == nil {
			t.Errorf("TBSCertificateLogEntryToLintableTBSCertificate(%s) succeeded, want error", name)
		}
	}
}

func TestParseErrorFields(t *testing.T) {
	tbs, entry := testElements(t)
	spki := elements(t, tbs[6])
	withoutTBSVersion := elements(t, splice(tbs, 0))
	withoutEntryVersion := elements(t, splice(entry, 0))
	cases := []struct {
		name    string
		input   []byte
		convert func([]byte) ([]byte, error)
		wantErr error
		context string
	}{
		{"tbs outer", nil, loggableEntry, errMalformedTBSCertificate, "outer SEQUENCE"},
		{"tbs trailing", append(sequence(tbs...), 0), loggableEntry, errMalformedTBSCertificate, "trailing data"},
		{"tbs version", splice(tbs, 0, []byte{0xa0, 0x00}), loggableEntry, errMalformedTBSCertificate, "version"},
		{"serial", splice(tbs, 1, testNull), loggableEntry, errMalformedTBSCertificate, "serialNumber"},
		{"signature", splice(tbs, 2, testNull), loggableEntry, errMalformedTBSCertificate, "signature"},
		{"tbs issuer", splice(tbs, 3, testNull), loggableEntry, errMalformedTBSCertificate, "issuer"},
		{"tbs validity", splice(tbs, 4, testNull), loggableEntry, errMalformedTBSCertificate, "validity"},
		{"tbs subject", splice(tbs, 5, testNull), loggableEntry, errMalformedTBSCertificate, "subject"},
		{"spki", splice(tbs, 6, testNull), loggableEntry, errMalformedTBSCertificate, "subjectPublicKeyInfo"},
		{"spki algorithm", splice(tbs, 6, sequence(testNull, spki[1])), loggableEntry, errMalformedTBSCertificate, "subjectPublicKeyInfo.algorithm"},
		{"spki key", splice(tbs, 6, sequence(spki[0], testNull)), loggableEntry, errMalformedTBSCertificate, "subjectPublicKeyInfo.subjectPublicKey"},
		{"spki trailing", splice(tbs, 6, sequence(spki[0], spki[1], testNull)), loggableEntry, errMalformedTBSCertificate, "subjectPublicKeyInfo trailing data"},
		{"tbs truncated ID", splice(tbs, 7, []byte{0x81, 0x05, 0x00}), loggableEntry, errMalformedTBSCertificate, "issuerUniqueID"},
		{"tbs forbidden ID", splice(withoutTBSVersion, 6, testSubjectUniqueID), loggableEntry, errMalformedTBSCertificate, "subjectUniqueID not allowed in v1"},
		{"tbs forbidden extensions", splice(tbs, 0), loggableEntry, errMalformedTBSCertificate, "extensions not allowed in v1"},
		{"tbs out of order", splice(tbs, 7, testSubjectUniqueID, testIssuerUniqueID), loggableEntry, errMalformedTBSCertificate, "unexpected or out-of-order issuerUniqueID"},
		{"tbs primitive extensions", splice(tbs, 7, append([]byte{0x83}, tbs[7][1:]...)), loggableEntry, errMalformedTBSCertificate, "malformed extensions tag"},
		{"tbs unknown trailer", splice(tbs, 7, testNull), loggableEntry, errMalformedTBSCertificate, "unexpected trailing field"},
		{"entry outer", nil, TBSCertificateLogEntryToLintableTBSCertificate, errMalformedLogEntry, "outer SEQUENCE"},
		{"entry trailing", append(sequence(entry...), 0), TBSCertificateLogEntryToLintableTBSCertificate, errMalformedLogEntry, "trailing data"},
		{"entry version", splice(entry, 0, []byte{0xa0, 0x00}), TBSCertificateLogEntryToLintableTBSCertificate, errMalformedLogEntry, "version"},
		{"entry issuer", splice(entry, 1, testNull), TBSCertificateLogEntryToLintableTBSCertificate, errMalformedLogEntry, "issuer"},
		{"entry validity", splice(entry, 2, testNull), TBSCertificateLogEntryToLintableTBSCertificate, errMalformedLogEntry, "validity"},
		{"entry subject", splice(entry, 3, testNull), TBSCertificateLogEntryToLintableTBSCertificate, errMalformedLogEntry, "subject"},
		{"entry algorithm", splice(entry, 4, testNull), TBSCertificateLogEntryToLintableTBSCertificate, errMalformedLogEntry, "subjectPublicKeyAlgorithm"},
		{"entry hash", splice(entry, 5, testNull), TBSCertificateLogEntryToLintableTBSCertificate, errMalformedLogEntry, "subjectPublicKeyInfoHash"},
		{"entry truncated ID", splice(entry, 6, []byte{0x82, 0x05, 0x00}), TBSCertificateLogEntryToLintableTBSCertificate, errMalformedLogEntry, "subjectUniqueID"},
		{"entry forbidden ID", splice(withoutEntryVersion, 5, testIssuerUniqueID), TBSCertificateLogEntryToLintableTBSCertificate, errMalformedLogEntry, "issuerUniqueID not allowed in v1"},
		{"entry forbidden extensions", splice(entry, 0, []byte{0xa0, 0x03, 0x02, 0x01, 0x01}), TBSCertificateLogEntryToLintableTBSCertificate, errMalformedLogEntry, "extensions not allowed in v2"},
		{"entry duplicate extensions", splice(entry, 6, entry[6], entry[6]), TBSCertificateLogEntryToLintableTBSCertificate, errMalformedLogEntry, "unexpected or out-of-order extensions"},
		{"entry constructed ID", splice(entry, 6, []byte{0xa1, 0x02, 0x00, 0x01}), TBSCertificateLogEntryToLintableTBSCertificate, errMalformedLogEntry, "malformed issuerUniqueID tag"},
		{"entry unknown trailer", splice(entry, 6, testNull), TBSCertificateLogEntryToLintableTBSCertificate, errMalformedLogEntry, "unexpected trailing field"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.convert(tc.input)
			if !errors.Is(err, tc.wantErr) || err.Error() != tc.wantErr.Error()+": "+tc.context {
				t.Errorf("error = %v, want %s: %s", err, tc.wantErr, tc.context)
			}
		})
	}
}

func TestUniqueIDs(t *testing.T) {
	tbs, _ := testElements(t)
	ext := tbs[7]
	for _, trailer := range [][][]byte{
		{},
		{testIssuerUniqueID},
		{testSubjectUniqueID},
		{testIssuerUniqueID, testSubjectUniqueID},
		{testSubjectUniqueID, ext},
		{testIssuerUniqueID, testSubjectUniqueID, ext},
	} {
		want := bytes.Join(trailer, nil)
		entry, err := loggableEntry(splice(tbs, 7, trailer...))
		if err != nil {
			t.Errorf("TBSCertificateToLoggableTBSCertificateLogEntry with trailer %x: %v", want, err)
			continue
		}
		if got := bytes.Join(elements(t, entry)[6:], nil); !bytes.Equal(got, want) {
			t.Errorf("log entry trailer = %x, want %x", got, want)
		}
		tbs2, err := TBSCertificateLogEntryToLintableTBSCertificate(entry)
		if err != nil {
			t.Errorf("TBSCertificateLogEntryToLintableTBSCertificate with trailer %x: %v", want, err)
			continue
		}
		if got := bytes.Join(elements(t, tbs2)[7:], nil); !bytes.Equal(got, want) {
			t.Errorf("TBSCertificate trailer = %x, want %x", got, want)
		}
	}
}

func TestVersionOptionalFields(t *testing.T) {
	tbs, entry := testElements(t)
	conversions := []struct {
		name    string
		base    [][]byte
		convert func([]byte) ([]byte, error)
	}{
		{"TBSCertificate", tbs, loggableEntry},
		{"TBSCertificateLogEntry", entry, TBSCertificateLogEntryToLintableTBSCertificate},
	}
	versions := []struct {
		name    string
		encoded []byte
		value   int
	}{
		{"v1", nil, 0},
		{"v2", []byte{0xa0, 0x03, 0x02, 0x01, 0x01}, 1},
		{"v3", []byte{0xa0, 0x03, 0x02, 0x01, 0x02}, 2},
	}
	for _, conversion := range conversions {
		for _, version := range versions {
			for mask := 0; mask < 8; mask++ {
				t.Run(fmt.Sprintf("%s/%s/fields-%d", conversion.name, version.name, mask), func(t *testing.T) {
					var trailer [][]byte
					if mask&1 != 0 {
						trailer = append(trailer, testIssuerUniqueID)
					}
					if mask&2 != 0 {
						trailer = append(trailer, testSubjectUniqueID)
					}
					if mask&4 != 0 {
						trailer = append(trailer, tbs[7])
					}
					fields := append([][]byte{version.encoded}, conversion.base[1:len(conversion.base)-1]...)
					input := sequence(append(fields, trailer...)...)
					output, err := conversion.convert(input)
					valid := (version.value != 0 || mask == 0) && (version.value == 2 || mask&4 == 0)
					if !valid {
						if err == nil {
							t.Fatal("invalid version and optional field combination accepted")
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					outputFields := elements(t, output)
					got := bytes.Join(outputFields[len(outputFields)-len(trailer):], nil)
					if want := bytes.Join(trailer, nil); !bytes.Equal(got, want) {
						t.Errorf("trailer = %x, want %x", got, want)
					}
				})
			}
		}
	}
}

// decodeRelativeOID returns the dotted decimal form of RELATIVE-OID contents
// octets, or "" if they are not minimally encoded.
func decodeRelativeOID(b []byte) string {
	var arcs []string
	var arc uint64
	for _, c := range b {
		if arc == 0 && c == 0x80 {
			return ""
		}
		arc = arc<<7 | uint64(c&0x7f)
		if c&0x80 == 0 {
			arcs = append(arcs, strconv.FormatUint(arc, 10))
			arc = 0
		}
	}
	return strings.Join(arcs, ".")
}

func FuzzCAIDName(f *testing.F) {
	for _, id := range []string{"32473.1", "0", "1.2.3", "18446744073709551615", "01", "1..2", ""} {
		f.Add(id)
	}
	f.Fuzz(func(t *testing.T, id string) {
		name, err := caIDName(id)
		if err != nil {
			return
		}
		if got := decodeRelativeOID(parseCAIDName(t, name)); got != id {
			t.Errorf("caIDName(%q) encodes %q", id, got)
		}
	})
}

func FuzzTBSCertificateToLoggableTBSCertificateLogEntry(f *testing.F) {
	// Seed with a valid input, so that the fuzzer gets past the signature
	// algorithm and issuer checks.
	f.Add(loggableTBSCertificate(f, newTestCertificate(f).RawTBSCertificate, testTrustAnchorID))
	f.Fuzz(func(t *testing.T, tbs []byte) {
		entry, err := loggableEntry(tbs)
		if err != nil {
			return
		}
		if got := parseLogEntry(t, entry).issuer; !bytes.Equal(got, testCAIDName(t)) {
			t.Errorf("issuer = %x, want the CA ID name", got)
		}
		if _, err := TBSCertificateLogEntryToLintableTBSCertificate(entry); err != nil {
			t.Errorf("cannot convert log entry %x back: %v", entry, err)
		}
	})
}

func FuzzTBSCertificateLogEntryToLintableTBSCertificate(f *testing.F) {
	f.Add(testLogEntry(f))
	f.Fuzz(func(t *testing.T, entry []byte) {
		tbs, err := TBSCertificateLogEntryToLintableTBSCertificate(entry)
		if err != nil {
			return
		}
		entry2, err := loggableEntry(loggableTBSCertificate(t, tbs, testTrustAnchorID))
		if err != nil {
			t.Fatalf("cannot convert TBSCertificate %x back: %v", tbs, err)
		}
		// Only the issuer and public key information are replaced.
		got, want := parseLogEntry(t, entry2), parseLogEntry(t, entry)
		want.issuer = testCAIDName(t)
		got.spkiAlgorithm, got.spkiHash = nil, nil
		want.spkiAlgorithm, want.spkiHash = nil, nil
		if !reflect.DeepEqual(got, want) {
			t.Errorf("round trip changed the log entry:\n got %x\nwant %x", entry2, entry)
		}
	})
}

// newTestMTC returns a Merkle Tree Certificate with the elements of a test
// TBSCertificate, as returned by testElements, and the given
// subjectPublicKeyInfo. The MTCProof is a placeholder.
func newTestMTC(t *testing.T, tbs [][]byte, spki []byte) []byte {
	t.Helper()
	issuer, err := caIDName("32473.1")
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := asn1.Marshal(int64(1<<48 | 42))
	mtcTBS := sequence(tbs[0], serial, mtcProofAlgorithm, issuer, tbs[4], tbs[5], spki, tbs[7])
	return sequence(mtcTBS, mtcProofAlgorithm, []byte{0x03, 0x03, 0x00, 0x01, 0x02})
}

func TestMTCToLintableTBSCertificate(t *testing.T) {
	tbs, _ := testElements(t)
	algorithm := func(oid asn1.ObjectIdentifier, params ...[]byte) []byte {
		var b cryptobyte.Builder
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1ObjectIdentifier(oid)
			for _, p := range params {
				b.AddBytes(p)
			}
		})
		return b.BytesOrPanic()
	}
	key := []byte{0x03, 0x02, 0x00, 0xff}
	ecKey := func(curve asn1.ObjectIdentifier) []byte {
		der, _ := asn1.Marshal(curve)
		return sequence(algorithm(asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}, der), key)
	}
	tests := []struct {
		name string
		spki []byte
		keep bool
	}{
		{"P-256", tbs[6], true},
		{"rsaEncryption", dummyRSASubjectPublicKeyInfo, true},
		{"P-224", ecKey(asn1.ObjectIdentifier{1, 3, 132, 0, 33}), true},
		{"id-RSASSA-PSS", sequence(algorithm(oidRSASSAPSS), key), true},
		{"id-Ed25519", sequence(algorithm(asn1.ObjectIdentifier{1, 3, 101, 112}), key), true},
		{"unknown algorithm", sequence(algorithm(asn1.ObjectIdentifier{1, 2, 3}), key), true},
		{"id-ml-dsa-44", sequence(algorithm(oidMLDSA44), key), false},
		{"id-ml-dsa-65", sequence(algorithm(oidMLDSA65), key), false},
		{"id-ml-dsa-87", sequence(algorithm(oidMLDSA87), key), false},
	}
	for _, test := range tests {
		for _, preservePQC := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/preservePQCKeys=%t", test.name, preservePQC), func(t *testing.T) {
				mtc := newTestMTC(t, tbs, test.spki)
				got, err := MTCToLintableTBSCertificate(mtc, preservePQC)
				if err != nil {
					t.Fatal(err)
				}

				// The result is the conversion of the logged entry, except for
				// the public key.
				entry, err := loggableEntry(elements(t, mtc)[0])
				if err != nil {
					t.Fatal(err)
				}
				want, err := TBSCertificateLogEntryToLintableTBSCertificate(entry)
				if err != nil {
					t.Fatal(err)
				}
				gotElems, wantElems := elements(t, got), elements(t, want)
				wantSPKI := wantElems[6]
				if test.keep || preservePQC {
					wantSPKI = test.spki
				}
				if !bytes.Equal(gotElems[6], wantSPKI) {
					t.Errorf("subjectPublicKeyInfo = %x, want %x", gotElems[6], wantSPKI)
				}
				if !bytes.Equal(splice(gotElems, 6, nil), splice(wantElems, 6, nil)) {
					t.Errorf("MTCToLintableTBSCertificate = %x, want %x with subjectPublicKeyInfo %x", got, want, wantSPKI)
				}
			})
		}
	}
}

func TestMTCToLintableTBSCertificateParses(t *testing.T) {
	cert := newTestCertificate(t)
	tbs, _ := testElements(t)
	got, err := MTCToLintableTBSCertificate(newTestMTC(t, tbs, cert.RawSubjectPublicKeyInfo), false)
	if err != nil {
		t.Fatal(err)
	}
	parsed := parseTBSCertificate(t, got)
	if !parsed.PublicKey.(*ecdsa.PublicKey).Equal(cert.PublicKey) {
		t.Errorf("public key = %v, want %v", parsed.PublicKey, cert.PublicKey)
	}
	if !bytes.Equal(parsed.RawIssuer, dummyTBSCertificateIssuer) || parsed.SignatureAlgorithm != x509.ECDSAWithSHA384 {
		t.Errorf("issuer = %v, signature algorithm = %v, want the dummy values", parsed.Issuer, parsed.SignatureAlgorithm)
	}
}

func TestMTCToLintableTBSCertificateMalformed(t *testing.T) {
	tbs, _ := testElements(t)
	mtc := newTestMTC(t, tbs, tbs[6])
	cert := elements(t, mtc)
	mtcTBS := elements(t, cert[0])
	for name, input := range map[string][]byte{
		"empty":                      nil,
		"truncated":                  mtc[:len(mtc)-1],
		"trailing data":              append(append([]byte{}, mtc...), 0),
		"TBSCertificate":             cert[0],
		"missing signatureValue":     sequence(cert[0], cert[1]),
		"extra field":                sequence(cert[0], cert[1], cert[2], testNull),
		"classic signatureAlgorithm": sequence(cert[0], dummySignatureAlgorithm, cert[2]),
		"classic signature":          sequence(splice(mtcTBS, 2, dummySignatureAlgorithm), cert[1], cert[2]),
		"mtcProof with parameters":   sequence(cert[0], sequence(elements(t, mtcProofAlgorithm)[0], testNull), cert[2]),
		"malformed TBSCertificate":   sequence(splice(mtcTBS, 6), cert[1], cert[2]),
		"classic certificate":        newTestCertificate(t).Raw,
	} {
		if _, err := MTCToLintableTBSCertificate(input, false); err == nil {
			t.Errorf("MTCToLintableTBSCertificate(%s) succeeded, want error", name)
		}
	}
}

func TestMTCToLintableTBSCertificateSubjectKeyIdentifier(t *testing.T) {
	tbs, _ := testElements(t)
	mldsaKey := make([]byte, 1312)
	if _, err := rand.Read(mldsaKey); err != nil {
		t.Fatal(err)
	}
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1ObjectIdentifier(oidMLDSA44)
		})
		b.AddASN1BitString(mldsaKey)
	})
	mldsaSPKI := b.BytesOrPanic()
	ecKey, _ := subjectPublicKey(dummyECDSASubjectPublicKeyInfo)

	// The test certificate's extensions, to which a subjectKeyIdentifier is
	// added.
	s := cryptobyte.String(tbs[7])
	var otherExtensions cryptobyte.String
	if !s.ReadASN1(&otherExtensions, tagExtensions) {
		t.Fatal("cannot parse test extensions")
	}
	withSKI := func(keyIdentifier []byte, critical bool) []byte {
		var b cryptobyte.Builder
		b.AddASN1(tagExtensions, func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
				for _, ext := range elements(t, otherExtensions) {
					b.AddBytes(ext)
				}
				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
					b.AddASN1ObjectIdentifier(oidSubjectKeyIdentifier)
					if critical {
						b.AddASN1Boolean(true)
					}
					b.AddASN1(cbasn1.OCTET_STRING, func(b *cryptobyte.Builder) {
						b.AddASN1OctetString(keyIdentifier)
					})
				})
			})
		})
		return b.BytesOrPanic()
	}

	type testCase struct {
		name           string
		spki           []byte
		preservePQC    bool
		critical       bool
		keyIdentifier  []byte
		wantIdentifier []byte
	}
	var tests []testCase
	names := []string{
		"RFC 5280 method 1", "RFC 5280 method 2",
		"RFC 7093 method 1", "RFC 7093 method 2", "RFC 7093 method 3",
		"RFC 7093 method 4 SHA-1", "RFC 7093 method 4 SHA-256",
		"RFC 7093 method 4 SHA-384", "RFC 7093 method 4 SHA-512",
	}
	for i, method := range keyIdentifierMethods {
		ski := method(mldsaSPKI, mldsaKey)
		tests = append(tests,
			testCase{names[i], mldsaSPKI, false, false, ski, method(dummyECDSASubjectPublicKeyInfo, ecKey)},
			testCase{names[i] + " critical", mldsaSPKI, false, true, ski, method(dummyECDSASubjectPublicKeyInfo, ecKey)},
			testCase{names[i] + " preservePQCKeys", mldsaSPKI, true, false, ski, ski},
		)
	}
	unknown := bytes.Repeat([]byte{0x42}, 20)
	classicKey, _ := subjectPublicKey(tbs[6])
	classicSKI := keyIdentifierMethods[0](tbs[6], classicKey)
	tests = append(tests,
		testCase{"unknown method", mldsaSPKI, false, false, unknown, unknown},
		testCase{"classic key", tbs[6], false, false, classicSKI, classicSKI},
	)

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			mtcTBS := append(append([][]byte{}, tbs[:7]...), withSKI(test.keyIdentifier, test.critical))
			got, err := MTCToLintableTBSCertificate(newTestMTC(t, mtcTBS, test.spki), test.preservePQC)
			if err != nil {
				t.Fatal(err)
			}
			gotElems := elements(t, got)
			if want := withSKI(test.wantIdentifier, test.critical); !bytes.Equal(gotElems[7], want) {
				t.Errorf("extensions = %x, want %x", gotElems[7], want)
			}
		})
	}
}

func TestTBSCertificateToDummyKeyTBSCertificate(t *testing.T) {
	tbs, _ := testElements(t)
	spki := func(oid asn1.ObjectIdentifier, key []byte) []byte {
		var b cryptobyte.Builder
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1ObjectIdentifier(oid)
			})
			b.AddASN1BitString(key)
		})
		return b.BytesOrPanic()
	}
	// The test certificate's extensions, with a subjectKeyIdentifier computed
	// from key by RFC 5280 method 1.
	s := cryptobyte.String(tbs[7])
	var otherExtensions cryptobyte.String
	if !s.ReadASN1(&otherExtensions, tagExtensions) {
		t.Fatal("cannot parse test extensions")
	}
	extensionsWithSKI := func(spki []byte) []byte {
		key, _ := subjectPublicKey(spki)
		var b cryptobyte.Builder
		b.AddASN1(tagExtensions, func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
				for _, ext := range elements(t, otherExtensions) {
					b.AddBytes(ext)
				}
				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
					b.AddASN1ObjectIdentifier(oidSubjectKeyIdentifier)
					b.AddASN1(cbasn1.OCTET_STRING, func(b *cryptobyte.Builder) {
						b.AddASN1OctetString(keyIdentifierMethods[0](spki, key))
					})
				})
			})
		})
		return b.BytesOrPanic()
	}

	tests := []struct {
		name      string
		spki      []byte
		wantDummy []byte
	}{
		{"ML-DSA-44 key of the wrong length", spki(oidMLDSA44, make([]byte, 1311)), dummyECDSASubjectPublicKeyInfo},
		{"malformed RSA key", spki(oidRSAEncryption, []byte{0x30, 0x00}), dummyRSASubjectPublicKeyInfo},
		{"valid ECDSA key", tbs[6], dummyECDSASubjectPublicKeyInfo},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			in := sequence(tbs[0], tbs[1], tbs[2], tbs[3], tbs[4], tbs[5], test.spki, extensionsWithSKI(test.spki))
			got, err := TBSCertificateToDummyKeyTBSCertificate(in)
			if err != nil {
				t.Fatal(err)
			}
			want := sequence(tbs[0], tbs[1], tbs[2], tbs[3], tbs[4], tbs[5], test.wantDummy, extensionsWithSKI(test.wantDummy))
			if !bytes.Equal(got, want) {
				t.Errorf("got %x, want %x", got, want)
			}
		})
	}

	// The subjectPublicKeyInfo must still be a SEQUENCE of an
	// AlgorithmIdentifier and a BIT STRING.
	noKey := sequence(elements(t, tbs[6])[0])
	if _, err := TBSCertificateToDummyKeyTBSCertificate(sequence(tbs[0], tbs[1], tbs[2], tbs[3], tbs[4], tbs[5], noKey, tbs[7])); !errors.Is(err, errMalformedTBSCertificate) {
		t.Errorf("got error %v, want %v", err, errMalformedTBSCertificate)
	}
}

// withKeyUsage returns the extensions field of a test TBSCertificate or log
// entry with its keyUsage extension's extnValue replaced, and marked critical
// if critical is true.
func withKeyUsage(t *testing.T, extensionsField, extnValue []byte, critical bool) []byte {
	t.Helper()
	s := cryptobyte.String(extensionsField)
	var extensions cryptobyte.String
	if !s.ReadASN1(&extensions, tagExtensions) {
		t.Fatal("cannot parse test extensions")
	}
	var b cryptobyte.Builder
	b.AddASN1(tagExtensions, func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			for _, ext := range elements(t, extensions) {
				if fields := elements(t, ext); !bytes.Equal(fields[0], []byte{0x06, 0x03, 0x55, 0x1d, 0x0f}) {
					b.AddBytes(ext)
				}
			}
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1ObjectIdentifier(oidKeyUsage)
				if critical {
					b.AddASN1Boolean(true)
				}
				b.AddASN1OctetString(extnValue)
			})
		})
	})
	return b.BytesOrPanic()
}

func TestDummySubjectPublicKeyInfoForEncipherment(t *testing.T) {
	tbs, entry := testElements(t)
	var (
		digitalSignature = []byte{0x03, 0x02, 0x07, 0x80}
		keyEncipherment  = []byte{0x03, 0x02, 0x05, 0x20}
		dataEncipherment = []byte{0x03, 0x02, 0x04, 0x10}
		keyAgreement     = []byte{0x03, 0x02, 0x03, 0x08}
		bothUsages       = []byte{0x03, 0x02, 0x05, 0xa0}
		malformed        = []byte{0x04, 0x01, 0x20}
		trailingData     = []byte{0x03, 0x02, 0x05, 0x20, 0x00}
		mldsa44SPKI      = func() []byte {
			var b cryptobyte.Builder
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
					b.AddASN1ObjectIdentifier(oidMLDSA44)
				})
				b.AddASN1BitString(make([]byte, 1312))
			})
			return b.BytesOrPanic()
		}()
	)
	tests := []struct {
		name      string
		keyUsage  []byte
		critical  bool
		wantDummy []byte
	}{
		{"digitalSignature", digitalSignature, true, dummyECDSASubjectPublicKeyInfo},
		{"keyEncipherment", keyEncipherment, false, dummyRSASubjectPublicKeyInfo},
		{"dataEncipherment", dataEncipherment, false, dummyRSASubjectPublicKeyInfo},
		{"keyAgreement", keyAgreement, false, dummyECDSASubjectPublicKeyInfo},
		{"critical digitalSignature and keyEncipherment", bothUsages, true, dummyRSASubjectPublicKeyInfo},
		{"malformed keyUsage", malformed, false, dummyECDSASubjectPublicKeyInfo},
		{"keyUsage with trailing data", trailingData, false, dummyECDSASubjectPublicKeyInfo},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			// A log entry whose subjectPublicKeyAlgorithm is id-ecPublicKey.
			got, err := TBSCertificateLogEntryToLintableTBSCertificate(splice(entry, 6, withKeyUsage(t, entry[6], test.keyUsage, test.critical)))
			if err != nil {
				t.Fatal(err)
			}
			if spki := elements(t, got)[6]; !bytes.Equal(spki, test.wantDummy) {
				t.Errorf("log entry: subjectPublicKeyInfo = %x, want %x", spki, test.wantDummy)
			}

			// An MTC with an ML-DSA key.
			extensions := withKeyUsage(t, tbs[7], test.keyUsage, test.critical)
			got, err = MTCToLintableTBSCertificate(newTestMTC(t, append(append([][]byte{}, tbs[:7]...), extensions), mldsa44SPKI), false)
			if err != nil {
				t.Fatal(err)
			}
			if spki := elements(t, got)[6]; !bytes.Equal(spki, test.wantDummy) {
				t.Errorf("MTC: subjectPublicKeyInfo = %x, want %x", spki, test.wantDummy)
			}

			// A TBSCertificate with an ML-DSA key.
			got, err = TBSCertificateToDummyKeyTBSCertificate(sequence(tbs[0], tbs[1], tbs[2], tbs[3], tbs[4], tbs[5], mldsa44SPKI, extensions))
			if err != nil {
				t.Fatal(err)
			}
			if spki := elements(t, got)[6]; !bytes.Equal(spki, test.wantDummy) {
				t.Errorf("TBSCertificate: subjectPublicKeyInfo = %x, want %x", spki, test.wantDummy)
			}
		})
	}
}
