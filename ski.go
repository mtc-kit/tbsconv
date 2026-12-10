package tbsconv

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

var oidSubjectKeyIdentifier = asn1.ObjectIdentifier{2, 5, 29, 14}

// keyIdentifierMethods are the known methods of computing a
// subjectKeyIdentifier from a DER SubjectPublicKeyInfo and the octets of its
// subjectPublicKey. The methods that pkilint recognizes come first, in the
// order that it tries them.
var keyIdentifierMethods = []func(spki, publicKey []byte) []byte{
	// RFC 5280, Section 4.2.1.2, method 1: the SHA-1 hash of the key.
	func(_, key []byte) []byte {
		h := sha1.Sum(key)
		return h[:]
	},
	// RFC 5280, Section 4.2.1.2, method 2: the four-bit type field 0100
	// followed by the least significant 60 bits of the SHA-1 hash of the key.
	func(_, key []byte) []byte {
		h := sha1.Sum(key)
		h[12] = 0x40 | h[12]&0x0f
		return h[12:]
	},
	// RFC 7093, Section 2, methods 1 to 3: the leftmost 160 bits of the
	// SHA-256, SHA-384 or SHA-512 hash of the key.
	func(_, key []byte) []byte {
		h := sha256.Sum256(key)
		return h[:20]
	},
	func(_, key []byte) []byte {
		h := sha512.Sum384(key)
		return h[:20]
	},
	func(_, key []byte) []byte {
		h := sha512.Sum512(key)
		return h[:20]
	},
	// RFC 7093, Section 2, method 4: the hash of the DER
	// SubjectPublicKeyInfo.
	func(spki, _ []byte) []byte {
		h := sha1.Sum(spki)
		return h[:]
	},
	func(spki, _ []byte) []byte {
		h := sha256.Sum256(spki)
		return h[:]
	},
	func(spki, _ []byte) []byte {
		h := sha512.Sum384(spki)
		return h[:]
	},
	func(spki, _ []byte) []byte {
		h := sha512.Sum512(spki)
		return h[:]
	},
}

// subjectPublicKey returns the octets of the subjectPublicKey BIT STRING of a
// DER SubjectPublicKeyInfo, which must have no unused bits.
func subjectPublicKey(spki []byte) ([]byte, bool) {
	s := cryptobyte.String(spki)
	var body, key cryptobyte.String
	if !s.ReadASN1(&body, cbasn1.SEQUENCE) || !body.SkipASN1(cbasn1.SEQUENCE) ||
		!body.ReadASN1(&key, cbasn1.BIT_STRING) || len(key) == 0 || key[0] != 0 {
		return nil, false
	}
	return key[1:], true
}

// recomputeKeyIdentifier finds the method in keyIdentifierMethods that
// computes keyIdentifier from oldSPKI, and returns the key identifier that the
// same method computes from newSPKI.
func recomputeKeyIdentifier(keyIdentifier, oldSPKI, newSPKI []byte) ([]byte, bool) {
	oldKey, ok := subjectPublicKey(oldSPKI)
	if !ok {
		return nil, false
	}
	newKey, ok := subjectPublicKey(newSPKI)
	if !ok {
		return nil, false
	}
	for _, method := range keyIdentifierMethods {
		if bytes.Equal(method(oldSPKI, oldKey), keyIdentifier) {
			return method(newSPKI, newKey), true
		}
	}
	return nil, false
}

// replaceSubjectKeyIdentifier returns trailer, the issuerUniqueID,
// subjectUniqueID and extensions fields of a TBSCertificate, with its
// subjectKeyIdentifier for oldSPKI replaced by one for newSPKI, computed by
// the same method. If the subjectKeyIdentifier is missing, malformed or
// computed by an unknown method, trailer is returned unchanged. All other
// fields are copied byte for byte.
func replaceSubjectKeyIdentifier(trailer, oldSPKI, newSPKI []byte) []byte {
	s := cryptobyte.String(trailer)
	var issuerUniqueID, subjectUniqueID, extensions, extensionsBody cryptobyte.String
	if !readOptionalElement(&s, &issuerUniqueID, tagIssuerUniqueID) ||
		!readOptionalElement(&s, &subjectUniqueID, tagSubjectUniqueID) ||
		!s.ReadASN1(&extensions, tagExtensions) || !s.Empty() ||
		!extensions.ReadASN1(&extensionsBody, cbasn1.SEQUENCE) || !extensions.Empty() {
		return trailer
	}

	replaced := false
	var b cryptobyte.Builder
	b.AddBytes(issuerUniqueID)
	b.AddBytes(subjectUniqueID)
	b.AddASN1(tagExtensions, func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			for !extensionsBody.Empty() {
				var extension cryptobyte.String
				if !extensionsBody.ReadASN1Element(&extension, cbasn1.SEQUENCE) {
					b.SetError(errMalformedTBSCertificate)
					return
				}
				newExtension, ok := replaceKeyIdentifierExtension(extension, oldSPKI, newSPKI)
				if ok {
					extension = newExtension
					replaced = true
				}
				b.AddBytes(extension)
			}
		})
	})
	out, err := b.Bytes()
	if err != nil || !replaced {
		return trailer
	}
	return out
}

// replaceKeyIdentifierExtension returns extension with its key identifier
// recomputed for newSPKI, if it is a subjectKeyIdentifier extension computed
// from oldSPKI by a known method.
func replaceKeyIdentifierExtension(extension, oldSPKI, newSPKI []byte) ([]byte, bool) {
	s := cryptobyte.String(extension)
	var body, critical, extnValue cryptobyte.String
	var oid asn1.ObjectIdentifier
	var keyIdentifier []byte
	if !s.ReadASN1(&body, cbasn1.SEQUENCE) || !body.ReadASN1ObjectIdentifier(&oid) ||
		!oid.Equal(oidSubjectKeyIdentifier) ||
		!readOptionalElement(&body, &critical, cbasn1.BOOLEAN) ||
		!body.ReadASN1(&extnValue, cbasn1.OCTET_STRING) || !body.Empty() ||
		!extnValue.ReadASN1Bytes(&keyIdentifier, cbasn1.OCTET_STRING) || !extnValue.Empty() {
		return nil, false
	}
	newKeyIdentifier, ok := recomputeKeyIdentifier(keyIdentifier, oldSPKI, newSPKI)
	if !ok {
		return nil, false
	}

	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1ObjectIdentifier(oid)
		b.AddBytes(critical)
		b.AddASN1(cbasn1.OCTET_STRING, func(b *cryptobyte.Builder) {
			b.AddASN1OctetString(newKeyIdentifier)
		})
	})
	out, err := b.Bytes()
	return out, err == nil
}
