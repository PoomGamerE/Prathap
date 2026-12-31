package request

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"
)

func certificate(t *testing.T) *x509.Certificate {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	form := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, form, form, &private.PublicKey, private)
	if err != nil {
		t.Fatal(err)
	}
	made, _ := x509.ParseCertificate(der)
	return made
}

func must(t *testing.T, value any) []byte {
	t.Helper()
	der, err := asn1.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func wrap(tag int, parts ...[]byte) asn1.RawValue {
	var body []byte
	for _, part := range parts {
		body = append(body, part...)
	}
	return asn1.RawValue{Class: asn1.ClassUniversal, Tag: tag, IsCompound: true, Bytes: body}
}

func attr(t *testing.T, oid asn1.ObjectIdentifier, value []byte) []byte {
	return must(t, wrap(asn1.TagSequence, must(t, oid), must(t, wrap(asn1.TagSet, value))))
}

func signingCertificate(t *testing.T, digest []byte) []byte {
	id := must(t, wrap(asn1.TagSequence, must(t, digest)))
	return must(t, wrap(asn1.TagSequence, must(t, wrap(asn1.TagSequence, id))))
}

func TestCheck(t *testing.T) {
	cert := certificate(t)
	print := sha256.Sum256(cert.Raw)
	content := attr(t, oidContentType, must(t, oidData))
	digest := attr(t, oidMessageDigest, must(t, make([]byte, 32)))
	names := attr(t, oidSigningCertV2, signingCertificate(t, print[:]))
	set := func(parts ...[]byte) []byte { return must(t, wrap(asn1.TagSet, parts...)) }

	if err := Check(set(content, digest, names), crypto.SHA256, cert); err != nil {
		t.Fatalf("a proper request was refused: %v", err)
	}
	enveloped := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
	bad := map[string][]byte{
		"nothing":                {},
		"a certificate":          cert.RawTBSCertificate,
		"text":                   []byte("log in to example.com"),
		"no digest":              set(content, names),
		"no certificate":         set(content, digest),
		"no content type":        set(digest, names),
		"a timestamp token":      set(attr(t, oidContentType, must(t, enveloped)), digest, names),
		"short digest":           set(content, attr(t, oidMessageDigest, must(t, make([]byte, 20))), names),
		"someone else's":         set(content, digest, attr(t, oidSigningCertV2, signingCertificate(t, make([]byte, 32)))),
		"digest twice":           set(content, digest, digest, names),
		"an unknown attribute":   set(content, digest, names, attr(t, asn1.ObjectIdentifier{1, 2, 3}, must(t, 1))),
		"trailing data":          append(set(content, digest, names), 0),
		"attributes in a list":   must(t, wrap(asn1.TagSequence, content, digest, names)),
		"an attribute cut short": set(content, digest, names[:len(names)-1]),
	}
	for name, data := range bad {
		if Check(data, crypto.SHA256, cert) == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestHash(t *testing.T) {
	for _, name := range []string{"sha1", "md5", "", "SHA256"} {
		if _, err := Hash(name); err == nil {
			t.Errorf("%q was accepted", name)
		}
	}
}

func FuzzCheck(f *testing.F) {
	f.Add([]byte{0x31, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = Check(data, crypto.SHA256, &x509.Certificate{Raw: []byte("x")})
	})
}
