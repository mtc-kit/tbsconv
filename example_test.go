package tbsconv_test

import (
	"crypto"
	"crypto/x509"
	"log"
	"os"

	"github.com/mtc-kit/tbsconv"
)

func ExampleToTBSCertificateLogEntry() {
	der, err := os.ReadFile("cert.der")
	if err != nil {
		log.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		log.Fatal(err)
	}
	entry, err := tbsconv.ToTBSCertificateLogEntry(cert.RawTBSCertificate)
	if err != nil {
		log.Fatal(err)
	}
	// An MTCLogEntry's tbs_cert_entry_data holds the contents octets, i.e.
	// entry without its SEQUENCE tag and length.
	_ = entry
}

func ExampleToTBSCertificateLogEntryWithIssuer() {
	// A TBSCertificate built by the CA's existing issuance software.
	tbs, err := os.ReadFile("tbs_cert.der")
	if err != nil {
		log.Fatal(err)
	}
	entry, err := tbsconv.ToTBSCertificateLogEntryWithIssuer(tbs, "32473.1")
	if err != nil {
		log.Fatal(err)
	}
	// The Merkle Tree CA with trust anchor ID 32473.1 can now add entry to its
	// issuance log.
	_ = entry
}

func ExampleToLoggableTBSCertificateLogEntry() {
	// A TBSCertificate built by the CA's issuance software, whose signature
	// algorithm is id-alg-mtcProof and whose issuer is the CA ID name of the
	// Merkle Tree CA with trust anchor ID 32473.1.
	tbs, err := os.ReadFile("tbs_cert.der")
	if err != nil {
		log.Fatal(err)
	}
	entry, err := tbsconv.ToLoggableTBSCertificateLogEntry(tbs, "32473.1", crypto.SHA256)
	if err != nil {
		log.Fatal(err)
	}
	// The Merkle Tree CA can now add entry to its issuance log.
	_ = entry
}

func ExampleToTBSCertificate() {
	entry, err := os.ReadFile("tbs_cert_entry.der")
	if err != nil {
		log.Fatal(err)
	}
	tbs, err := tbsconv.ToTBSCertificate(entry)
	if err != nil {
		log.Fatal(err)
	}
	// tbs can now be wrapped in a Certificate with a placeholder signature
	// and passed to a certificate linter.
	_ = tbs
}

func ExampleFromMTC() {
	// A standalone or landmark-relative Merkle Tree Certificate.
	mtc, err := os.ReadFile("mtc.der")
	if err != nil {
		log.Fatal(err)
	}
	tbs, err := tbsconv.FromMTC(mtc, false)
	if err != nil {
		log.Fatal(err)
	}
	// tbs keeps the certificate's public key unless it is an ML-DSA key
	// (pass true to keep ML-DSA keys too), and can be wrapped in a Certificate with a placeholder signature and
	// passed to a certificate linter.
	_ = tbs
}
