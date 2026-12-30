package tbsconv

import (
	"encoding/asn1"
	"encoding/base64"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

var (
	oidCountryName      = asn1.ObjectIdentifier{2, 5, 4, 6}
	oidOrganizationName = asn1.ObjectIdentifier{2, 5, 4, 10}
	oidCommonName       = asn1.ObjectIdentifier{2, 5, 4, 3}
	oidECDSAWithSHA384  = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	oidRSAEncryption    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidRSASSAPSS        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	oidMLDSA44          = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	oidMLDSA65          = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	oidMLDSA87          = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
	oidMTCProof         = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 67}
	oidKeyUsage         = asn1.ObjectIdentifier{2, 5, 29, 15}
)

// The numbers of the keyEncipherment and dataEncipherment bits in the KeyUsage
// BIT STRING (RFC 5280, Section 4.2.1.3).
const (
	keyUsageKeyEncipherment  = 2
	keyUsageDataEncipherment = 3
)

// mtcProofAlgorithm is the id-alg-mtcProof AlgorithmIdentifier, whose
// parameters must be omitted.
var mtcProofAlgorithm = func() []byte {
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1ObjectIdentifier(oidMTCProof)
	})
	return b.BytesOrPanic()
}()

var (
	dummyTBSCertificateIssuer      = buildDummyTBSCertificateIssuer()
	dummySignatureAlgorithm        = buildDummySignatureAlgorithm()
	dummyECDSASubjectPublicKeyInfo = mustDecodeBase64(dummyECDSASubjectPublicKeyInfoBase64)
	dummyRSASubjectPublicKeyInfo   = mustDecodeBase64(dummyRSASubjectPublicKeyInfoBase64)
)

// The dummy subject public keys were generated randomly for this package,
// and their private keys were discarded at once. Unlike a key with a
// well-known or trivially small private key, they do not trip linters that
// check for weak or compromised keys, yet no one can sign with them.
const (
	// A P-384 id-ecPublicKey SubjectPublicKeyInfo.
	dummyECDSASubjectPublicKeyInfoBase64 = "" +
		"MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEKwckdDKQrUl3JaVJ3uO7qpUYZpMpXOdw" +
		"IvOU3PncKT6EAer1hhFR3mYAOjkaW6KDQW2yGdl8eZiRXox1zVa6IAoOGLfempUq" +
		"OMv50JPtcRWA4qt8Np76kbBc4FtZNpe8"
	// A 2048-bit rsaEncryption SubjectPublicKeyInfo with exponent 65537.
	dummyRSASubjectPublicKeyInfoBase64 = "" +
		"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAztpKWtpo+qjfTw1pn1zy" +
		"UOwzRcpe3I65nZDCmtMxxn7LM/jvg4zLdBBLUQtV5CL074VclT8x7QLgExVtcFwn" +
		"DJrLgRkmAnHSzFzLOyGYQQajv2Seoy5TBUYDfKR9nJ9NieRk/tbnkickeFmZEGid" +
		"3DTDXyu1wRemf6Yb0yU3POY7UYqvD8DcpU/APWKPEQqGFX0XZCbz5q8eTxglrhHl" +
		"DjpU83dqzcGmpXKG2B3sJK56e9DxOeBB4j5MU+av4FbGBvT7gUTDdDvJgqgDIEOq" +
		"ykDOEr/FoKzlnHjUQBB8o9YaO/PGYHm8maTqGSPaCAoR2mpSn2C9Hm0IojVCeFbr" +
		"lQIDAQAB"
)

func mustDecodeBase64(s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// buildDummyTBSCertificateIssuer returns a name that meets the Baseline
// Requirements for the subject of a CA certificate (Section 7.1.2.10.2) and
// the name encoding rules (Section 7.1.4): countryName, organizationName and
// commonName, in that order, each in its own RDN.
func buildDummyTBSCertificateIssuer() []byte {
	attributes := []struct {
		oid   asn1.ObjectIdentifier
		tag   cbasn1.Tag
		value string
	}{
		// XX is the ISO 3166-1 user-assigned code for an unknown country.
		{oidCountryName, cbasn1.PrintableString, "XX"},
		{oidOrganizationName, cbasn1.UTF8String, "Dummy Organization"},
		{oidCommonName, cbasn1.UTF8String, "Dummy Merkle Tree CA"},
	}
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		for _, a := range attributes {
			b.AddASN1(cbasn1.SET, func(b *cryptobyte.Builder) {
				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
					b.AddASN1ObjectIdentifier(a.oid)
					b.AddASN1(a.tag, func(b *cryptobyte.Builder) {
						b.AddBytes([]byte(a.value))
					})
				})
			})
		}
	})
	return b.BytesOrPanic()
}

// buildDummySignatureAlgorithm returns the ecdsa-with-SHA384
// AlgorithmIdentifier, with the parameters omitted as required by RFC 5758.
func buildDummySignatureAlgorithm() []byte {
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1ObjectIdentifier(oidECDSAWithSHA384)
	})
	return b.BytesOrPanic()
}

// dummySubjectPublicKeyInfo returns the dummy SubjectPublicKeyInfo that
// replaces a subject public key whose algorithm is the DER AlgorithmIdentifier
// algorithm, in a TBSCertificate whose issuerUniqueID, subjectUniqueID and
// extensions fields are trailer: the RSA key for rsaEncryption or
// id-RSASSA-PSS, or if the keyUsage extension asserts keyEncipherment or
// dataEncipherment (which only RSA keys support), and the ECDSA key for
// anything else.
func dummySubjectPublicKeyInfo(algorithm, trailer []byte) []byte {
	s := cryptobyte.String(algorithm)
	var body cryptobyte.String
	var oid asn1.ObjectIdentifier
	if s.ReadASN1(&body, cbasn1.SEQUENCE) && body.ReadASN1ObjectIdentifier(&oid) &&
		(oid.Equal(oidRSAEncryption) || oid.Equal(oidRSASSAPSS)) || assertsEncipherment(trailer) {
		return dummyRSASubjectPublicKeyInfo
	}
	return dummyECDSASubjectPublicKeyInfo
}

// assertsEncipherment reports whether trailer, the issuerUniqueID,
// subjectUniqueID and extensions fields of a TBSCertificate or
// TBSCertificateLogEntry, has a keyUsage extension that asserts
// keyEncipherment or dataEncipherment. A malformed keyUsage extension asserts
// nothing.
func assertsEncipherment(trailer []byte) bool {
	s := cryptobyte.String(trailer)
	var extensions, extensionsBody cryptobyte.String
	if !s.SkipOptionalASN1(tagIssuerUniqueID) || !s.SkipOptionalASN1(tagSubjectUniqueID) ||
		!s.ReadASN1(&extensions, tagExtensions) ||
		!extensions.ReadASN1(&extensionsBody, cbasn1.SEQUENCE) {
		return false
	}
	for !extensionsBody.Empty() {
		var extension, extnValue cryptobyte.String
		var oid asn1.ObjectIdentifier
		var keyUsage asn1.BitString
		if !extensionsBody.ReadASN1(&extension, cbasn1.SEQUENCE) || !extension.ReadASN1ObjectIdentifier(&oid) {
			return false
		}
		if !oid.Equal(oidKeyUsage) {
			continue
		}
		return extension.SkipOptionalASN1(cbasn1.BOOLEAN) &&
			extension.ReadASN1(&extnValue, cbasn1.OCTET_STRING) &&
			extnValue.ReadASN1BitString(&keyUsage) && extnValue.Empty() &&
			(keyUsage.At(keyUsageKeyEncipherment) == 1 || keyUsage.At(keyUsageDataEncipherment) == 1)
	}
	return false
}

// isMLDSAAlgorithm reports whether the DER AlgorithmIdentifier algorithm is
// id-ml-dsa-44, id-ml-dsa-65 or id-ml-dsa-87. The MTC draft does not restrict
// subject public key algorithms, but these are the ones allowed for MTCs by
// the draft Chrome Quantum-resistant Root Program (CQRP) policy, and classic
// certificate linters do not support them.
func isMLDSAAlgorithm(algorithm []byte) bool {
	s := cryptobyte.String(algorithm)
	var body cryptobyte.String
	var oid asn1.ObjectIdentifier
	return s.ReadASN1(&body, cbasn1.SEQUENCE) && body.ReadASN1ObjectIdentifier(&oid) &&
		(oid.Equal(oidMLDSA44) || oid.Equal(oidMLDSA65) || oid.Equal(oidMLDSA87))
}
