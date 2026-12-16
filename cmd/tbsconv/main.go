// Command tbsconv converts between the TBSCertificate structure of RFC 5280
// and the TBSCertificateLogEntry structure of Merkle Tree Certificates, and
// converts Merkle Tree Certificates to TBSCertificates.
package main

import (
	"bytes"
	"crypto"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/mtc-kit/tbsconv"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

const usage = `Usage: tbsconv tbs-to-loggable-entry -trust-anchor-id id [-pem] [file]
       tbsconv entry-to-lintable-tbs [-pem] [file]
       tbsconv mtc-to-lintable-tbs [-preserve-pqc] [-pem] [file]

Commands:
  tbs-to-loggable-entry
        convert a TBSCertificate, or the TBSCertificate of a Certificate, to
        the TBSCertificateLogEntry that the Merkle Tree CA with the given
        trust anchor ID logs; its signature algorithm must be id-alg-mtcProof
        and its issuer the CA's CA ID name
  entry-to-lintable-tbs
        convert a TBSCertificateLogEntry, or its contents octets as found in
        an MTCLogEntry, to a TBSCertificate for linting, which must never be
        signed
  mtc-to-lintable-tbs
        convert a standalone or landmark-relative Merkle Tree Certificate to
        a TBSCertificate for linting, which must never be signed, keeping its
        subject public key unless it is an ML-DSA key (or always, with
        -preserve-pqc)

The input is read from file, or from standard input if file is omitted or "-",
and may be DER or PEM. The output is written to standard output.

Flags:
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// run runs the command with the given arguments, excluding the program name,
// and returns the exit status.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tbsconv", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() {
		fmt.Fprint(flags.Output(), usage)
		flags.PrintDefaults()
	}
	pemOut := flags.Bool("pem", false, "write PEM instead of DER")
	trustAnchorID := flags.String("trust-anchor-id", "", "`trust anchor ID` of the Merkle Tree CA, such as 32473.1, whose CA ID\nname the issuer must be (tbs-to-loggable-entry only, and required)")
	preservePQC := flags.Bool("preserve-pqc", false, "keep ML-DSA subject public keys instead of replacing them with a dummy\nP-384 key (mtc-to-lintable-tbs only)")
	if len(args) < 1 || args[0] != "tbs-to-loggable-entry" && args[0] != "entry-to-lintable-tbs" && args[0] != "mtc-to-lintable-tbs" {
		flags.Usage()
		return 2
	}
	if err := flags.Parse(args[1:]); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if flags.NArg() > 1 || (args[0] == "tbs-to-loggable-entry") != (*trustAnchorID != "") || args[0] != "mtc-to-lintable-tbs" && *preservePQC {
		flags.Usage()
		return 2
	}

	in, err := readInput(flags.Arg(0), stdin)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	var out []byte
	var pemType string
	switch args[0] {
	case "tbs-to-loggable-entry":
		if in, err = tbsCertificate(in); err == nil {
			out, err = tbsconv.TBSCertificateToLoggableTBSCertificateLogEntry(in, *trustAnchorID, crypto.SHA256)
		}
		pemType = "TBS CERTIFICATE LOG ENTRY"
	case "entry-to-lintable-tbs":
		if in, err = logEntry(in); err == nil {
			out, err = tbsconv.TBSCertificateLogEntryToLintableTBSCertificate(in)
		}
		pemType = "TBS CERTIFICATE"
	case "mtc-to-lintable-tbs":
		out, err = tbsconv.MTCToLintableTBSCertificate(in, *preservePQC)
		pemType = "TBS CERTIFICATE"
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	if *pemOut {
		out = pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: out})
	}
	if _, err := stdout.Write(out); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

// readInput reads the named file, or stdin, and decodes it if it is PEM.
func readInput(name string, stdin io.Reader) ([]byte, error) {
	var data []byte
	var err error
	if name == "" || name == "-" {
		name = "standard input"
		data, err = io.ReadAll(stdin)
	} else {
		data, err = os.ReadFile(name)
	}
	if err != nil {
		return nil, err
	}
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("-----BEGIN ")) {
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, fmt.Errorf("%s: malformed PEM", name)
		}
		return block.Bytes, nil
	}
	return data, nil
}

// tbsCertificate returns the tbsCertificate field of a Certificate, or der
// itself if it is not a Certificate.
func tbsCertificate(der []byte) ([]byte, error) {
	// A TBSCertificate starts with a [0] or an INTEGER, never a SEQUENCE.
	s := cryptobyte.String(der)
	var body, tbs cryptobyte.String
	if !s.ReadASN1(&body, cbasn1.SEQUENCE) || !body.PeekASN1Tag(cbasn1.SEQUENCE) {
		return der, nil
	}
	if !s.Empty() || !body.ReadASN1Element(&tbs, cbasn1.SEQUENCE) ||
		!body.SkipASN1(cbasn1.SEQUENCE) || !body.SkipASN1(cbasn1.BIT_STRING) ||
		!body.Empty() {
		return nil, fmt.Errorf("tbsconv: malformed Certificate")
	}
	return tbs, nil
}

// logEntry adds the outer SEQUENCE tag and length to data if it holds only
// the contents octets of a TBSCertificateLogEntry.
func logEntry(data []byte) ([]byte, error) {
	s := cryptobyte.String(data)
	if s.SkipASN1(cbasn1.SEQUENCE) && s.Empty() {
		return data, nil
	}
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddBytes(data)
	})
	return b.Bytes()
}
