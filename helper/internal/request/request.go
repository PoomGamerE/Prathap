// Package request decides what this program is willing to sign.
//
// A security key signs whatever it is given. If the server were taken over, it could ask for
// a signature that means something else entirely, such as a login or another certificate. So
// only one kind of data is accepted: the signed attributes of a CMS signature, as used in
// PDF files, naming the very certificate the owner agreed to use.
package request

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
)

var (
	oidContentType      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMessageDigest    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidSigningTime      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 5}
	oidAlgorithmProtect = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 52}
	oidSigningCertV2    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}
	oidRevocationInfo   = asn1.ObjectIdentifier{1, 2, 840, 113583, 1, 1, 8}
	oidData             = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}

	oidSHA256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
)

type attribute struct {
	Type   asn1.ObjectIdentifier
	Values asn1.RawValue `asn1:"set"`
}

type algorithm struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

// Hash returns the hash named by the server, if it is one a PDF signature may use.
func Hash(name string) (crypto.Hash, error) {
	switch name {
	case "sha256":
		return crypto.SHA256, nil
	case "sha384":
		return crypto.SHA384, nil
	case "sha512":
		return crypto.SHA512, nil
	}
	return 0, fmt.Errorf("hash %q is not allowed", name)
}

// Sum hashes data with one of the hashes that Hash returns.
func Sum(hash crypto.Hash, data []byte) []byte {
	h := hash.New()
	h.Write(data)
	return h.Sum(nil)
}

// Check returns nil only if data is a set of signed attributes for a PDF signature made with
// the given certificate, and holds nothing else.
func Check(data []byte, hash crypto.Hash, certificate *x509.Certificate) error {
	var set asn1.RawValue
	rest, err := asn1.Unmarshal(data, &set)
	if err != nil || len(rest) != 0 {
		return errors.New("not a single DER value")
	}
	if set.Class != asn1.ClassUniversal || set.Tag != asn1.TagSet || !set.IsCompound {
		return errors.New("not a set of attributes")
	}
	seen := map[string]bool{}
	for left := set.Bytes; len(left) > 0; {
		var item attribute
		if left, err = asn1.Unmarshal(left, &item); err != nil {
			return errors.New("not a set of attributes")
		}
		name := item.Type.String()
		if seen[name] {
			return fmt.Errorf("attribute %s appears twice", name)
		}
		seen[name] = true
		if err := checkAttribute(item, hash, certificate); err != nil {
			return err
		}
	}
	for _, needed := range []asn1.ObjectIdentifier{oidContentType, oidMessageDigest, oidSigningCertV2} {
		if !seen[needed.String()] {
			return fmt.Errorf("attribute %s is missing", needed)
		}
	}
	return nil
}

func checkAttribute(item attribute, hash crypto.Hash, certificate *x509.Certificate) error {
	value := item.Values.Bytes
	switch {
	case item.Type.Equal(oidContentType):
		var kind asn1.ObjectIdentifier
		if rest, err := asn1.Unmarshal(value, &kind); err != nil || len(rest) != 0 || !kind.Equal(oidData) {
			return errors.New("the content is not document data")
		}
	case item.Type.Equal(oidMessageDigest):
		var digest []byte
		if rest, err := asn1.Unmarshal(value, &digest); err != nil || len(rest) != 0 || len(digest) != hash.Size() {
			return errors.New("the document digest has the wrong form")
		}
	case item.Type.Equal(oidSigningCertV2):
		return checkCertificate(value, certificate)
	case item.Type.Equal(oidSigningTime), item.Type.Equal(oidAlgorithmProtect), item.Type.Equal(oidRevocationInfo):
	default:
		return fmt.Errorf("attribute %s does not belong in a PDF signature", item.Type)
	}
	return nil
}

func checkCertificate(value []byte, certificate *x509.Certificate) error {
	wrong := errors.New("the request names another certificate")
	var signing, list, first asn1.RawValue
	if rest, err := asn1.Unmarshal(value, &signing); err != nil || len(rest) != 0 {
		return wrong
	}
	if _, err := asn1.Unmarshal(signing.Bytes, &list); err != nil {
		return wrong
	}
	if _, err := asn1.Unmarshal(list.Bytes, &first); err != nil {
		return wrong
	}
	// ESSCertIDv2: hashAlgorithm is left out when it is SHA-256.
	content := first.Bytes
	named := algorithm{Algorithm: oidSHA256}
	if len(content) > 0 && content[0] == 0x30 {
		var err error
		if content, err = asn1.Unmarshal(content, &named); err != nil {
			return wrong
		}
	}
	var digest []byte
	if _, err := asn1.Unmarshal(content, &digest); err != nil {
		return wrong
	}
	var expected []byte
	switch {
	case named.Algorithm.Equal(oidSHA256):
		sum := sha256.Sum256(certificate.Raw)
		expected = sum[:]
	case named.Algorithm.Equal(oidSHA384):
		sum := sha512.Sum384(certificate.Raw)
		expected = sum[:]
	case named.Algorithm.Equal(oidSHA512):
		sum := sha512.Sum512(certificate.Raw)
		expected = sum[:]
	}
	if expected == nil || !bytes.Equal(digest, expected) {
		return wrong
	}
	return nil
}
