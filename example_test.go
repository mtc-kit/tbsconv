package tbsconv_test

import (
	"crypto"
	"log"
	"os"

	"github.com/mtc-kit/tbsconv"
)

func ExampleTBSCertificateToLoggableTBSCertificateLogEntry() {
	// A TBSCertificate built by the CA's issuance software, whose signature
	// algorithm is id-alg-mtcProof and whose issuer is the CA ID name of the
	// Merkle Tree CA with trust anchor ID 32473.1.
	tbs, err := os.ReadFile("tbs_cert.der")
	if err != nil {
		log.Fatal(err)
	}
	entry, err := tbsconv.TBSCertificateToLoggableTBSCertificateLogEntry(tbs, "32473.1", crypto.SHA256)
	if err != nil {
		log.Fatal(err)
	}
	// The Merkle Tree CA can now add entry to its issuance log.
	_ = entry
}

func ExampleTBSCertificateLogEntryToLintableTBSCertificate() {
	entry, err := os.ReadFile("tbs_cert_entry.der")
	if err != nil {
		log.Fatal(err)
	}
	tbs, err := tbsconv.TBSCertificateLogEntryToLintableTBSCertificate(entry)
	if err != nil {
		log.Fatal(err)
	}
	// tbs can now be wrapped in a Certificate with a placeholder signature
	// and passed to a certificate linter.
	_ = tbs
}

func ExampleMTCToLintableTBSCertificate() {
	// A standalone or landmark-relative Merkle Tree Certificate.
	mtc, err := os.ReadFile("mtc.der")
	if err != nil {
		log.Fatal(err)
	}
	tbs, err := tbsconv.MTCToLintableTBSCertificate(mtc, false)
	if err != nil {
		log.Fatal(err)
	}
	// tbs keeps the certificate's public key unless it is an ML-DSA key
	// (pass true to keep ML-DSA keys too), and can be wrapped in a Certificate with a placeholder signature and
	// passed to a certificate linter.
	_ = tbs
}
