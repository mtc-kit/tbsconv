# tbsconv
Convert between TBSCertificate and TBSCertificateLogEntry

`tbsconv` is a Go library and command-line tool that converts between the
`TBSCertificate` structure of
[RFC 5280](https://www.rfc-editor.org/rfc/rfc5280#section-4.1) and the
`TBSCertificateLogEntry` structure of
[Merkle Tree Certificates](https://github.com/ietf-plants-wg/merkle-tree-certs)
(draft-ietf-plants-merkle-tree-certs).

## Use cases

* **Lint MTC log entries (entry → `TBSCertificate`).** Certificate linters
  such as zlint and pkilint only understand `TBSCertificate`. A Merkle Tree CA
  can convert each entry before adding it to its issuance log, and a monitor
  can do the same for entries it finds in a log. Either way, existing linters
  can then check the subject, validity and extensions, which are copied
  unchanged.
* **Lint issued MTCs (MTC → `TBSCertificate`).** A standalone or
  landmark-relative Merkle Tree Certificate is signed with `id-alg-mtcProof`
  and has a CA ID name as its issuer, which classic linters do not understand.
  `MTCToLintableTBSCertificate` gives the same `TBSCertificate` as converting
  the certificate's log entry: the serial number, signature algorithm and
  issuer are replaced by the dummy values that
  `TBSCertificateLogEntryToLintableTBSCertificate` uses, so linters do not
  reject them. Unlike `TBSCertificateLogEntryToLintableTBSCertificate`, it
  keeps the certificate's real subject public key, so linters can check the
  key too. ML-DSA keys are replaced by a dummy key unless `preservePQCKeys` is
  true.
* **Lint certificates with unparseable keys (`TBSCertificate` →
  `TBSCertificate`).** A linter that parses the whole certificate fails if the
  subject public key is malformed, for example an ML-DSA key of the wrong
  length. `TBSCertificateToDummyKeyTBSCertificate` replaces only the subject
  public key with the dummy key described below, so that such linters can
  still check every other field. A `subjectKeyIdentifier` computed from the
  original key is recomputed from the dummy key by the same method.
* **Issue MTCs from a classic CA (`TBSCertificate` → entry).** A CA's existing
  issuance software already builds `TBSCertificate`s from its certificate
  profiles. To issue the same certificate as an MTC, the CA builds the
  `TBSCertificate` with `id-alg-mtcProof` as the signature algorithm and its
  own CA ID name as the issuer, converts it with
  `TBSCertificateToLoggableTBSCertificateLogEntry` and its own trust anchor
  ID, and adds the resulting `TBSCertificateLogEntry` to its issuance log. The
  conversion replaces nothing: any other signature algorithm or issuer is an
  error. The `TBSCertificate`'s serial number and signature algorithm are
  dropped and the subject public key is hashed, as the draft requires. The CA
  keeps its profiles, request validation and issuance software, and replaces
  signing each certificate with logging it.

## Installation

Library:

```sh
go get github.com/mtc-kit/tbsconv
```

Command-line tool:

```sh
go install github.com/mtc-kit/tbsconv/cmd/tbsconv@latest
```

## Command-line usage

```
tbsconv tbs-to-loggable-entry -trust-anchor-id id [-pem] [file]
tbsconv entry-to-lintable-tbs [-pem] [file]
tbsconv mtc-to-lintable-tbs [-preserve-pqc] [-pem] [file]
```

* `tbs-to-loggable-entry` converts a `Certificate` or `TBSCertificate` to the
  `TBSCertificateLogEntry` that the Merkle Tree CA with the given trust anchor
  ID, such as `32473.1`, logs, as
  `TBSCertificateToLoggableTBSCertificateLogEntry` does with SHA-256. The
  signature algorithm must be `id-alg-mtcProof` and the issuer must be the
  CA's CA ID name. A Merkle Tree Certificate is accepted too, and gives the
  log entry that it certifies.
* `entry-to-lintable-tbs` converts a `TBSCertificateLogEntry` to a
  `TBSCertificate`. The input can also be just the contents octets, as found
  in an `MTCLogEntry`.
* `mtc-to-lintable-tbs` converts a standalone or landmark-relative Merkle Tree
  Certificate to a `TBSCertificate`. Its signature algorithm must be
  `id-alg-mtcProof`. The serial number, signature algorithm and issuer are
  replaced by the same dummy values as for `entry-to-lintable-tbs`. The
  subject public key is kept unless it is an ML-DSA key (see
  [Dummy values](#dummy-values)). With `-preserve-pqc`, ML-DSA keys are kept
  too.

The tool reads `file`, or standard input if `file` is omitted or `-`. The input
can be DER or PEM. The output goes to standard output as DER, or as PEM with
`-pem`.

For `tbs-to-loggable-entry` and `mtc-to-lintable-tbs`, a Certificate's outer
DER SEQUENCE must contain, in order, a `tbsCertificate` SEQUENCE, a
`signatureAlgorithm` SEQUENCE, and a `signatureValue` BIT STRING, with no
trailing bytes inside or after the outer SEQUENCE. The signature, or the
MTCProof for `mtc-to-lintable-tbs`, is not verified.

```sh
tbsconv tbs-to-loggable-entry -trust-anchor-id 32473.1 -pem tbs.pem > entry.pem
tbsconv entry-to-lintable-tbs entry.pem | openssl asn1parse -inform DER -i
tbsconv mtc-to-lintable-tbs -pem mtc.pem > tbs.pem
```

## Library usage

```go
// TBSCertificate whose signature algorithm is id-alg-mtcProof and whose
// issuer is the CA ID name for trust anchor ID 32473.1 -> the
// TBSCertificateLogEntry that the CA logs
entry, err := tbsconv.TBSCertificateToLoggableTBSCertificateLogEntry(
	tbsDER, "32473.1", crypto.SHA256,
)

// TBSCertificateLogEntry -> TBSCertificate
tbs, err := tbsconv.TBSCertificateLogEntryToLintableTBSCertificate(entry)

// Merkle Tree Certificate (standalone or landmark-relative) -> TBSCertificate,
// replacing an ML-DSA subject public key with a dummy key
tbs, err = tbsconv.MTCToLintableTBSCertificate(mtcDER, false)

// The same, but keeping an ML-DSA subject public key
tbs, err = tbsconv.MTCToLintableTBSCertificate(mtcDER, true)

// TBSCertificate -> the same TBSCertificate with a dummy subject public key
tbs, err = tbsconv.TBSCertificateToDummyKeyTBSCertificate(tbsDER)
```

All functions take and return complete DER encodings. In an `MTCLogEntry`,
`tbs_cert_entry_data` holds only the *contents octets* of a
`TBSCertificateLogEntry`. Add or remove the outer `SEQUENCE` tag and length
when you move data between the two.

## Field mapping

| TBSCertificate         | TBSCertificateLogEntry      | TBSCertificate → entry              | entry → TBSCertificate     | MTC → TBSCertificate                               |
|------------------------|-----------------------------|-------------------------------------|----------------------------|----------------------------------------------------|
| `version`              | `version`                   | copied                              | copied                     | copied                                             |
| `serialNumber`         | —                           | dropped                             | dummy (see below)          | dummy (see below)                                  |
| `signature`            | —                           | dropped (must be `id-alg-mtcProof`) | `ecdsa-with-SHA384`        | `ecdsa-with-SHA384`                                |
| `issuer`               | `issuer`                    | copied (must be the CA ID name)     | dummy BR-compliant CA name | dummy BR-compliant CA name                         |
| `validity`             | `validity`                  | copied                              | copied                     | copied                                             |
| `subject`              | `subject`                   | copied                              | copied                     | copied                                             |
| `subjectPublicKeyInfo` | `subjectPublicKeyAlgorithm` | SPKI `algorithm`                    | dummy RSA or P-384 SPKI    | copied, or dummy RSA or P-384 if ML-DSA            |
|                        | `subjectPublicKeyInfoHash`  | SHA-256 of the DER SPKI             | (discarded)                | —                                                  |
| `issuerUniqueID`       | `issuerUniqueID`            | copied                              | copied                     | copied                                             |
| `subjectUniqueID`      | `subjectUniqueID`           | copied                              | copied                     | copied                                             |
| `extensions`           | `extensions`                | copied                              | copied                     | copied, with SKI recomputed if ML-DSA key replaced |

In the MTC column, the source is the MTC's own `TBSCertificate` field.

The library copies fields byte for byte, so it never re-encodes them.

### Dummy values

* **Issuer in a `TBSCertificate`.** The CA/Browser Forum Baseline Requirements
  require a subscriber certificate's issuer to match the issuing CA's subject.
  For CA certificates, sections 7.1.2.10.2 and 7.1.4 require `countryName`,
  `organizationName` and `commonName`, each in its own RDN and in that order.
  The library uses `C=XX, O=Dummy Organization, CN=Dummy Merkle Tree CA`, where
  `XX` is the ISO 3166-1 user-assigned code. `countryName` is a
  `PrintableString` and the other attributes are `UTF8String`s.
* **Subject public key in a `TBSCertificate`.** A log entry carries only a hash
  of the key, so the library uses a dummy key that works with classic
  certificate linters. If the log entry's `subjectPublicKeyAlgorithm` is
  `rsaEncryption` or `id-RSASSA-PSS`, or if the `keyUsage` extension asserts
  `keyEncipherment` or `dataEncipherment` (which only RSA keys support), the
  key is a 2048-bit
  `rsaEncryption` key with exponent 65537. Otherwise, it is a P-384
  `id-ecPublicKey` key. Both keys were
  generated randomly for this library and their private keys were discarded,
  so they pass linters that check for weak or compromised keys, such as those
  integrated by [pkimetal](https://github.com/pkimetal/pkimetal). The original
  `subjectPublicKeyAlgorithm` is not preserved.
* **Subject public key in a `TBSCertificate` converted from an MTC.** An MTC
  carries the real subject public key, so `MTCToLintableTBSCertificate` keeps
  it, letting classic linters report any problems with it. The exception is an
  ML-DSA-44, ML-DSA-65 or ML-DSA-87 key. The MTC draft does not restrict key
  algorithms, but these are the ones that the draft Chrome Quantum-resistant
  Root Program (CQRP) policy allows for MTCs, and classic linters do not
  support them. Such a key is replaced by the dummy key described above (the
  P-384 key, unless `keyUsage` asserts `keyEncipherment` or
  `dataEncipherment`),
  unless `preservePQCKeys` is true (`-preserve-pqc` on the command line), for
  linters that can check ML-DSA keys.
* **Subject key identifier in a `TBSCertificate` converted from an MTC.** When
  `MTCToLintableTBSCertificate` replaces an ML-DSA key, it finds the method that
  computes the `subjectKeyIdentifier` extension's key identifier from the
  ML-DSA key. It then replaces the key identifier with the result of the same
  method on the dummy key, so linters such as pkilint report the method that
  the certificate uses. The known methods are methods 1 and 2 of
  [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.2) and
  methods 1 to 4 of [RFC 7093](https://www.rfc-editor.org/rfc/rfc7093#section-2).
  For method 4, the hash can be SHA-1, SHA-256, SHA-384 or SHA-512. A key
  identifier computed by any other method is kept unchanged. A
  `TBSCertificate` converted from a log entry keeps its key identifier
  unchanged, because the log entry does not carry the key.
* **Serial number in a `TBSCertificate`.** The serial number is a positive
  16-octet integer taken from the SHA-256 hash of the log entry. As a result,
  the output is deterministic and distinct entries get distinct serial
  numbers. For an MTC, the log entry is the one that the certificate
  certifies, so `MTCToLintableTBSCertificate` gives the same serial number as
  `TBSCertificateLogEntryToLintableTBSCertificate` on that entry.
* **Signature algorithm in a `TBSCertificate`.** The library uses
  `ecdsa-with-SHA384` with the parameters omitted.

## Caveats

* The conversions lose information. A `TBSCertificate` converted from a log
  entry has a dummy signature algorithm and issuer, so
  `TBSCertificateToLoggableTBSCertificateLogEntry` rejects it. If they are set
  back to `id-alg-mtcProof` and the CA ID name, converting it back keeps every
  field except `subjectPublicKeyAlgorithm` and `subjectPublicKeyInfoHash`,
  which then describe the dummy key.
* The issuer of a `TBSCertificateLogEntry`, and of every certificate issued
  from it, is the Merkle Tree CA's *CA ID* name. This name has one RDN with one
  `id-rdna-trustAnchorID` (1.3.6.1.5.5.7.25.3) attribute, whose value is a
  `RELATIVE-OID`. For trust anchor ID `32473.1`, which is built on the private
  enterprise number reserved for documentation by RFC 5612, the name in
  RFC 4514 syntax is `1.3.6.1.5.5.7.25.3=#0d0481fd5901`.
* A `TBSCertificate` produced by this library is only for inspection and
  linting. Never sign it with a real CA key.
* The version must be a DER-encoded v1, v2 or v3 value; v1 must be omitted
  because it is the default. Unique IDs require v2 or v3, and extensions
  require v3. Otherwise, the input is parsed only enough to locate each
  field. Field contents, such as extensions, are not validated. A CA that
  issues MTCs with this library must validate and lint its `TBSCertificate`s
  as it does today.

Malformed input errors identify the field being read where possible. Because
parsing is shallow and fields can have the same tag, the reported field may
follow the actual error.
