// Package tbsconv converts between the TBSCertificate structure of RFC 5280
// and the TBSCertificateLogEntry structure of Merkle Tree Certificates
// (draft-ietf-plants-merkle-tree-certs).
//
// The two structures are defined as follows:
//
//	TBSCertificate ::= SEQUENCE {
//	    version               [0] EXPLICIT Version DEFAULT v1,
//	    serialNumber              CertificateSerialNumber,
//	    signature                 AlgorithmIdentifier,
//	    issuer                    Name,
//	    validity                  Validity,
//	    subject                   Name,
//	    subjectPublicKeyInfo      SubjectPublicKeyInfo,
//	    issuerUniqueID        [1] IMPLICIT UniqueIdentifier OPTIONAL,
//	    subjectUniqueID       [2] IMPLICIT UniqueIdentifier OPTIONAL,
//	    extensions            [3] EXPLICIT Extensions OPTIONAL }
//
//	TBSCertificateLogEntry ::= SEQUENCE {
//	    version               [0] EXPLICIT Version DEFAULT v1,
//	    issuer                    Name,
//	    validity                  Validity,
//	    subject                   Name,
//	    subjectPublicKeyAlgorithm AlgorithmIdentifier,
//	    subjectPublicKeyInfoHash  OCTET STRING,
//	    issuerUniqueID        [1] IMPLICIT UniqueIdentifier OPTIONAL,
//	    subjectUniqueID       [2] IMPLICIT UniqueIdentifier OPTIONAL,
//	    extensions            [3] EXPLICIT Extensions OPTIONAL }
//
// The version, validity, subject, issuerUniqueID, subjectUniqueID and
// extensions fields are copied byte-for-byte in both directions. The remaining
// fields cannot be carried across, so they are dropped or replaced by dummy
// values:
//
//   - serialNumber and signature are dropped when converting to a
//     TBSCertificateLogEntry. When converting to a TBSCertificate, the serial
//     number is a positive 16-octet value derived from a SHA-256 hash of the
//     log entry, and the signature algorithm is ecdsa-with-SHA384.
//   - subjectPublicKeyInfo is replaced by its algorithm and SHA-256 hash when
//     converting to a TBSCertificateLogEntry. As the log entry only has the
//     hash, converting to a TBSCertificate yields a dummy public key: a
//     2048-bit RSA key if the subjectPublicKeyAlgorithm is rsaEncryption or
//     id-RSASSA-PSS, or a P-384 key otherwise. Both keys were generated
//     randomly and their private keys discarded, so they pass linters that
//     check for weak or known keys.
//   - issuer is replaced by a name that meets the rules of the target
//     structure. A TBSCertificateLogEntry gets the CA ID name of a Merkle
//     Tree CA: the one passed to [ToTBSCertificateLogEntryWithIssuer], or by
//     default the dummy one with trust anchor ID 32473.1, which uses the
//     private enterprise number reserved for documentation by RFC 5612. A
//     TBSCertificate gets the dummy name "C=XX, O=Dummy Organization,
//     CN=Dummy Merkle Tree CA", which meets the CA/Browser Forum Baseline
//     Requirements for a CA certificate subject.
//
// The conversions are therefore lossy. A TBSCertificate produced by this
// package is suitable for inspection and linting only, and must never be
// signed by a real CA. A Merkle Tree CA must build the log entries that it
// logs with [ToLoggableTBSCertificateLogEntry], which replaces nothing: it
// requires the TBSCertificate's signature algorithm to be id-alg-mtcProof and
// its issuer to be the CA's CA ID name already.
//
// [FromMTC] converts a Merkle Tree Certificate, standalone or
// landmark-relative, to a TBSCertificate for linting. It gives the same
// result as converting the certificate's log entry with [ToTBSCertificate]:
// the serial number, signature algorithm and issuer are replaced by the dummy
// values above. The difference is that it keeps the certificate's real
// subject public key unless it is an ML-DSA key, which classic certificate
// linters do not support. When it replaces an ML-DSA key, it also recomputes
// the subjectKeyIdentifier from the dummy key by the same method.
//
// All functions take and return DER encodings. A TBSCertificate can be
// obtained from a parsed certificate with [crypto/x509.Certificate.RawTBSCertificate].
// Note that an MTCLogEntry carries the contents octets of a
// TBSCertificateLogEntry, i.e. its encoding without the outer SEQUENCE tag
// and length.
package tbsconv

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

var (
	tagVersion         = cbasn1.Tag(0).Constructed().ContextSpecific()
	tagIssuerUniqueID  = cbasn1.Tag(1).ContextSpecific()
	tagSubjectUniqueID = cbasn1.Tag(2).ContextSpecific()
	tagExtensions      = cbasn1.Tag(3).Constructed().ContextSpecific()
	tagRelativeOID     = cbasn1.Tag(13)
)

var oidTrustAnchorID = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 25, 3} // id-rdna-trustAnchorID

var (
	errMalformedTBSCertificate = errors.New("tbsconv: malformed TBSCertificate")
	errMalformedLogEntry       = errors.New("tbsconv: malformed TBSCertificateLogEntry")
	errMalformedCertificate    = errors.New("tbsconv: malformed Certificate")
	errNotMTC                  = errors.New("tbsconv: signature algorithm is not id-alg-mtcProof")
	errIssuerMismatch          = errors.New("tbsconv: issuer is not the CA ID name of the Merkle Tree CA")
	errUnsupportedHash         = errors.New("tbsconv: unsupported hash function")
)

// ToLoggableTBSCertificateLogEntry converts a DER-encoded TBSCertificate to
// the DER-encoded TBSCertificateLogEntry that the Merkle Tree CA with the given
// trust anchor ID, in dotted decimal form such as "32473.1", appends to its
// issuance log.
//
// Nothing is replaced. The TBSCertificate's issuer must already be the CA's CA
// ID name, because the draft requires the issuer of the log entry, and of
// every certificate issued from it, to be that name. Any other issuer is an
// error, so a mismatch between the CA's issuance software and its issuance log
// is detected before anything is logged. Likewise, the TBSCertificate's
// signature algorithm must be id-alg-mtcProof, the signature algorithm of
// every certificate issued from the log entry, so that a TBSCertificate built
// for a classic CA is not logged by mistake. The serial number and signature
// algorithm are dropped, the subject public key info is replaced by its
// algorithm and hash, and all other fields are copied unmodified.
//
// hash is the hash function of the CA's issuance logs, which hashes the
// subject public key info. Only [crypto.SHA256] is supported.
func ToLoggableTBSCertificateLogEntry(tbsCertificate []byte, trustAnchorID string, hash crypto.Hash) ([]byte, error) {
	if hash != crypto.SHA256 {
		return nil, fmt.Errorf("%w: %v", errUnsupportedHash, hash)
	}
	issuer, err := caIDName(trustAnchorID)
	if err != nil {
		return nil, err
	}
	f, err := splitTBSCertificate(tbsCertificate)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(f.signature, mtcProofAlgorithm) {
		return nil, errNotMTC
	}
	if !bytes.Equal(f.issuer, issuer) {
		return nil, errIssuerMismatch
	}
	return buildLogEntry(f, f.issuer)
}

// ToTBSCertificateLogEntry converts a DER-encoded TBSCertificate to a
// DER-encoded TBSCertificateLogEntry.
//
// The serial number and signature algorithm are dropped, the issuer is
// replaced by a dummy Merkle Tree CA ID name, and the subject public key info
// is replaced by its algorithm and SHA-256 hash. All other fields are copied
// unmodified.
func ToTBSCertificateLogEntry(tbsCertificate []byte) ([]byte, error) {
	return toTBSCertificateLogEntry(tbsCertificate, dummyLogEntryIssuer)
}

// ToTBSCertificateLogEntryWithIssuer is like [ToTBSCertificateLogEntry], but
// sets the issuer to the CA ID name of the Merkle Tree CA with the given trust
// anchor ID, in dotted decimal form such as "32473.1".
func ToTBSCertificateLogEntryWithIssuer(tbsCertificate []byte, trustAnchorID string) ([]byte, error) {
	issuer, err := caIDName(trustAnchorID)
	if err != nil {
		return nil, err
	}
	return toTBSCertificateLogEntry(tbsCertificate, issuer)
}

// tbsCertificateFields holds the DER encoding of each field of a
// TBSCertificate that the conversions use. trailer holds the issuerUniqueID,
// subjectUniqueID and extensions fields.
type tbsCertificateFields struct {
	version, signature, issuer, validity, subject, spki, spkiAlgorithm, trailer []byte
}

func splitTBSCertificate(tbsCertificate []byte) (*tbsCertificateFields, error) {
	input := cryptobyte.String(tbsCertificate)
	var body, version, signature, issuer, validity, subject, spki cryptobyte.String
	var versionNumber int
	switch {
	case !input.ReadASN1(&body, cbasn1.SEQUENCE):
		return nil, fmt.Errorf("%w: outer SEQUENCE", errMalformedTBSCertificate)
	case !input.Empty():
		return nil, fmt.Errorf("%w: trailing data", errMalformedTBSCertificate)
	case !readVersion(&body, &version, &versionNumber):
		return nil, fmt.Errorf("%w: version", errMalformedTBSCertificate)
	case !body.SkipASN1(cbasn1.INTEGER):
		return nil, fmt.Errorf("%w: serialNumber", errMalformedTBSCertificate)
	case !body.ReadASN1Element(&signature, cbasn1.SEQUENCE):
		return nil, fmt.Errorf("%w: signature", errMalformedTBSCertificate)
	case !body.ReadASN1Element(&issuer, cbasn1.SEQUENCE):
		return nil, fmt.Errorf("%w: issuer", errMalformedTBSCertificate)
	case !body.ReadASN1Element(&validity, cbasn1.SEQUENCE):
		return nil, fmt.Errorf("%w: validity", errMalformedTBSCertificate)
	case !body.ReadASN1Element(&subject, cbasn1.SEQUENCE):
		return nil, fmt.Errorf("%w: subject", errMalformedTBSCertificate)
	case !body.ReadASN1Element(&spki, cbasn1.SEQUENCE):
		return nil, fmt.Errorf("%w: subjectPublicKeyInfo", errMalformedTBSCertificate)
	}
	trailer, field := readTrailer(&body, versionNumber)
	if field != "" {
		return nil, fmt.Errorf("%w: %s", errMalformedTBSCertificate, field)
	}

	spkiCopy := spki
	var spkiBody, spkiAlgorithm cryptobyte.String
	switch {
	case !spkiCopy.ReadASN1(&spkiBody, cbasn1.SEQUENCE):
		return nil, fmt.Errorf("%w: subjectPublicKeyInfo", errMalformedTBSCertificate)
	case !spkiBody.ReadASN1Element(&spkiAlgorithm, cbasn1.SEQUENCE):
		return nil, fmt.Errorf("%w: subjectPublicKeyInfo.algorithm", errMalformedTBSCertificate)
	case !spkiBody.SkipASN1(cbasn1.BIT_STRING):
		return nil, fmt.Errorf("%w: subjectPublicKeyInfo.subjectPublicKey", errMalformedTBSCertificate)
	case !spkiBody.Empty():
		return nil, fmt.Errorf("%w: subjectPublicKeyInfo trailing data", errMalformedTBSCertificate)
	}

	return &tbsCertificateFields{version, signature, issuer, validity, subject, spki, spkiAlgorithm, trailer}, nil
}

func toTBSCertificateLogEntry(tbsCertificate, issuer []byte) ([]byte, error) {
	f, err := splitTBSCertificate(tbsCertificate)
	if err != nil {
		return nil, err
	}
	return buildLogEntry(f, issuer)
}

func buildLogEntry(f *tbsCertificateFields, issuer []byte) ([]byte, error) {
	spkiHash := sha256.Sum256(f.spki)
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddBytes(f.version)
		b.AddBytes(issuer)
		b.AddBytes(f.validity)
		b.AddBytes(f.subject)
		b.AddBytes(f.spkiAlgorithm)
		b.AddASN1OctetString(spkiHash[:])
		b.AddBytes(f.trailer)
	})
	return b.Bytes()
}

// ToTBSCertificate converts a DER-encoded TBSCertificateLogEntry to a
// DER-encoded TBSCertificate.
//
// The serial number, signature algorithm, issuer and subject public key info
// are dummy values, as described in the package documentation. All other
// fields are copied unmodified.
func ToTBSCertificate(logEntry []byte) ([]byte, error) {
	return toTBSCertificate(logEntry, nil, nil)
}

// FromMTC converts a DER-encoded Merkle Tree Certificate, either standalone or
// landmark-relative, to a DER-encoded TBSCertificate.
//
// The certificate's signature algorithm must be id-alg-mtcProof. Its
// signature value, the MTCProof, is not parsed or verified.
//
// The result keeps the certificate's version, validity, subject,
// issuerUniqueID, subjectUniqueID and extensions unmodified, and replaces the
// fields that classic certificate linters would reject with the same values
// as [ToTBSCertificate] gives for the TBSCertificateLogEntry that the
// certificate certifies:
//
//   - serialNumber, which holds the log number and index, becomes a positive
//     16-octet value derived from a SHA-256 hash of that log entry.
//   - signature, id-alg-mtcProof, becomes ecdsa-with-SHA384.
//   - issuer, the Merkle Tree CA's CA ID name, becomes the dummy name
//     "C=XX, O=Dummy Organization, CN=Dummy Merkle Tree CA", which meets the
//     CA/Browser Forum Baseline Requirements for a CA certificate subject.
//
// The subjectPublicKeyInfo is kept, so that certificate linters can check it.
// If preservePQCKeys is false, an ML-DSA-44, ML-DSA-65 or ML-DSA-87 key, the
// algorithms that the draft Chrome Quantum-resistant Root Program (CQRP)
// policy allows for MTCs and that classic linters do not support, is replaced
// by the dummy P-384 key, as in [ToTBSCertificate]. If preservePQCKeys is
// true, such a key is kept too, for linters that can check it.
//
// If an ML-DSA key is replaced and the certificate has a subjectKeyIdentifier
// extension, the key identifier is recomputed from the dummy key with the
// method that computes the original key identifier from the ML-DSA key, so
// that linters identify the method that the certificate uses. The known
// methods are methods 1 and 2 of RFC 5280, Section 4.2.1.2, and methods 1 to 4
// of RFC 7093, Section 2, with SHA-1, SHA-256, SHA-384 or SHA-512 for method 4.
// A key identifier computed by any other method is kept unchanged.
func FromMTC(mtc []byte, preservePQCKeys bool) ([]byte, error) {
	input := cryptobyte.String(mtc)
	var body, tbs, signatureAlgorithm cryptobyte.String
	switch {
	case !input.ReadASN1(&body, cbasn1.SEQUENCE):
		return nil, fmt.Errorf("%w: outer SEQUENCE", errMalformedCertificate)
	case !input.Empty():
		return nil, fmt.Errorf("%w: trailing data", errMalformedCertificate)
	case !body.ReadASN1Element(&tbs, cbasn1.SEQUENCE):
		return nil, fmt.Errorf("%w: tbsCertificate", errMalformedCertificate)
	case !body.ReadASN1Element(&signatureAlgorithm, cbasn1.SEQUENCE):
		return nil, fmt.Errorf("%w: signatureAlgorithm", errMalformedCertificate)
	case !body.SkipASN1(cbasn1.BIT_STRING):
		return nil, fmt.Errorf("%w: signatureValue", errMalformedCertificate)
	case !body.Empty():
		return nil, fmt.Errorf("%w: unexpected trailing field", errMalformedCertificate)
	}

	f, err := splitTBSCertificate(tbs)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(signatureAlgorithm, mtcProofAlgorithm) || !bytes.Equal(f.signature, mtcProofAlgorithm) {
		return nil, errNotMTC
	}

	// The issuer of an MTC is its CA ID name, so this is the log entry that
	// the Merkle Tree CA logged.
	logEntry, err := buildLogEntry(f, f.issuer)
	if err != nil {
		return nil, err
	}
	if !preservePQCKeys && isMLDSAAlgorithm(f.spkiAlgorithm) {
		return toTBSCertificate(logEntry, nil, f.spki)
	}
	return toTBSCertificate(logEntry, f.spki, nil)
}

// toTBSCertificate converts a log entry to a TBSCertificate with the given
// subjectPublicKeyInfo, or a dummy one if spki is nil. If replacedSPKI is not
// nil, it is the real key that the dummy one replaces, and a
// subjectKeyIdentifier computed from it by a known method is recomputed from
// the dummy key by the same method.
func toTBSCertificate(logEntry, spki, replacedSPKI []byte) ([]byte, error) {
	input := cryptobyte.String(logEntry)
	var body, version, validity, subject, spkiAlgorithm cryptobyte.String
	var versionNumber int
	switch {
	case !input.ReadASN1(&body, cbasn1.SEQUENCE):
		return nil, fmt.Errorf("%w: outer SEQUENCE", errMalformedLogEntry)
	case !input.Empty():
		return nil, fmt.Errorf("%w: trailing data", errMalformedLogEntry)
	case !readVersion(&body, &version, &versionNumber):
		return nil, fmt.Errorf("%w: version", errMalformedLogEntry)
	case !body.SkipASN1(cbasn1.SEQUENCE):
		return nil, fmt.Errorf("%w: issuer", errMalformedLogEntry)
	case !body.ReadASN1Element(&validity, cbasn1.SEQUENCE):
		return nil, fmt.Errorf("%w: validity", errMalformedLogEntry)
	case !body.ReadASN1Element(&subject, cbasn1.SEQUENCE):
		return nil, fmt.Errorf("%w: subject", errMalformedLogEntry)
	case !body.ReadASN1Element(&spkiAlgorithm, cbasn1.SEQUENCE):
		return nil, fmt.Errorf("%w: subjectPublicKeyAlgorithm", errMalformedLogEntry)
	case !body.SkipASN1(cbasn1.OCTET_STRING):
		return nil, fmt.Errorf("%w: subjectPublicKeyInfoHash", errMalformedLogEntry)
	}
	trailer, field := readTrailer(&body, versionNumber)
	if field != "" {
		return nil, fmt.Errorf("%w: %s", errMalformedLogEntry, field)
	}

	// Clearing the top bit keeps the serial number positive, and setting the
	// next one keeps it at 16 octets (128 bits) in its minimal DER encoding.
	serial := sha256.Sum256(logEntry)
	serial[0] = serial[0]&0x7f | 0x40

	if spki == nil {
		spki = dummySubjectPublicKeyInfo(spkiAlgorithm)
		if replacedSPKI != nil {
			trailer = replaceSubjectKeyIdentifier(trailer, replacedSPKI, spki)
		}
	}
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddBytes(version)
		b.AddASN1(cbasn1.INTEGER, func(b *cryptobyte.Builder) {
			b.AddBytes(serial[:16])
		})
		b.AddBytes(dummySignatureAlgorithm)
		b.AddBytes(dummyTBSCertificateIssuer)
		b.AddBytes(validity)
		b.AddBytes(subject)
		b.AddBytes(spki)
		b.AddBytes(trailer)
	})
	return b.Bytes()
}

// caIDName returns the CA ID name for a trust anchor ID: a single RDN holding a
// single id-rdna-trustAnchorID attribute whose value is a RELATIVE-OID.
func caIDName(trustAnchorID string) ([]byte, error) {
	var arcs []uint64
	for _, s := range strings.Split(trustAnchorID, ".") {
		// Rejecting leading zeros gives each trust anchor ID a single spelling.
		arc, err := strconv.ParseUint(s, 10, 64)
		if err != nil || len(s) > 1 && s[0] == '0' {
			return nil, fmt.Errorf("tbsconv: invalid trust anchor ID %q", trustAnchorID)
		}
		arcs = append(arcs, arc)
	}

	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SET, func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1ObjectIdentifier(oidTrustAnchorID)
				b.AddASN1(tagRelativeOID, func(b *cryptobyte.Builder) {
					for _, arc := range arcs {
						addBase128(b, arc)
					}
				})
			})
		})
	})
	return b.Bytes()
}

// addBase128 adds n in the base-128 encoding used for OID arcs.
func addBase128(b *cryptobyte.Builder, n uint64) {
	digits := 1
	for m := n >> 7; m > 0; m >>= 7 {
		digits++
	}
	for i := digits - 1; i >= 0; i-- {
		digit := byte(n>>(7*i)) & 0x7f
		if i > 0 {
			digit |= 0x80
		}
		b.AddUint8(digit)
	}
}

// readOptionalElement reads the element with the given tag into out if it is
// next in s, and leaves out empty otherwise.
func readOptionalElement(s, out *cryptobyte.String, tag cbasn1.Tag) bool {
	if !s.PeekASN1Tag(tag) {
		*out = nil
		return true
	}
	return s.ReadASN1Element(out, tag)
}

func readVersion(s, out *cryptobyte.String, value *int) bool {
	if !readOptionalElement(s, out, tagVersion) {
		return false
	}
	if len(*out) == 0 {
		*value = 0
		return true
	}
	version := *out
	var contents cryptobyte.String
	return version.ReadASN1(&contents, tagVersion) &&
		contents.ReadASN1Integer(value) && contents.Empty() &&
		(*value == 1 || *value == 2)
}

// readTrailer consumes the issuerUniqueID, subjectUniqueID and extensions
// fields, which end both structures. On failure it returns an error context.
func readTrailer(s *cryptobyte.String, version int) ([]byte, string) {
	trailer := *s
	fields := []struct {
		tag  cbasn1.Tag
		name string
	}{
		{tagIssuerUniqueID, "issuerUniqueID"},
		{tagSubjectUniqueID, "subjectUniqueID"},
		{tagExtensions, "extensions"},
	}
	for _, field := range fields {
		var element cryptobyte.String
		if !readOptionalElement(s, &element, field.tag) {
			return nil, field.name
		}
		if len(element) > 0 && (version == 0 || version == 1 && field.tag == tagExtensions) {
			return nil, fmt.Sprintf("%s not allowed in v%d", field.name, version+1)
		}
	}
	if !s.Empty() {
		for _, field := range fields {
			if s.PeekASN1Tag(field.tag) {
				return nil, "unexpected or out-of-order " + field.name
			}
			if (*s)[0]&^0x20 == byte(field.tag)&^0x20 {
				return nil, "malformed " + field.name + " tag"
			}
		}
		return nil, "unexpected trailing field"
	}
	return trailer, ""
}
