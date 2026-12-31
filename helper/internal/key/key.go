// Package key finds certificates on a YubiKey (or another PIV card) and signs with them.
package key

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"

	"github.com/go-piv/piv-go/v2/piv"
)

var (
	// ErrNotFound means no key, or not the one with the certificate that was asked for.
	ErrNotFound = errors.New("security key not found")
	// ErrBlocked means the PIN has been locked by too many wrong attempts.
	ErrBlocked = errors.New("PIN locked")
)

// WrongPIN carries how many attempts are left.
type WrongPIN struct{ Left int }

func (e *WrongPIN) Error() string { return fmt.Sprintf("wrong PIN, %d left", e.Left) }

// Entry is one certificate and the slot it lives in.
type Entry struct {
	Slot        string
	Certificate *x509.Certificate
}

// Cards picks readers: YubiKeys, or those whose name contains filter.
type Cards struct{ Filter string }

func slots() []piv.Slot {
	all := []piv.Slot{
		piv.SlotSignature, piv.SlotAuthentication, piv.SlotKeyManagement, piv.SlotCardAuthentication,
	}
	for id := uint32(0x82); id <= 0x95; id++ {
		if slot, ok := piv.RetiredKeyManagementSlot(id); ok {
			all = append(all, slot)
		}
	}
	return all
}

// Readers lists the matching card readers that are plugged in now.
func (c Cards) Readers() ([]string, error) {
	names, err := piv.Cards()
	if err != nil {
		return nil, err
	}
	filter := strings.ToLower(c.Filter)
	if filter == "" {
		filter = "yubikey"
	}
	var found []string
	for _, name := range names {
		if strings.Contains(strings.ToLower(name), filter) {
			found = append(found, name)
		}
	}
	return found, nil
}

func supported(certificate *x509.Certificate) bool {
	switch public := certificate.PublicKey.(type) {
	case *rsa.PublicKey:
		return public.N.BitLen() >= 2048
	case *ecdsa.PublicKey:
		return public.Curve == elliptic.P256() || public.Curve == elliptic.P384()
	case ed25519.PublicKey:
		return true
	}
	return false
}

// List reads every usable certificate. No PIN is needed: certificates are public.
func (c Cards) List() ([]Entry, error) {
	readers, err := c.Readers()
	if err != nil {
		return nil, err
	}
	var (
		entries []Entry
		opened  bool
		failed  error
	)
	for _, reader := range readers {
		card, err := piv.Open(reader)
		if err != nil {
			// An empty reader, or a key that another program is using right now.
			failed = fmt.Errorf("%s: %w", reader, err)
			continue
		}
		opened = true
		for _, slot := range slots() {
			certificate, err := card.Certificate(slot)
			if err == nil && supported(certificate) {
				entries = append(entries, Entry{Slot: slot.String(), Certificate: certificate})
			}
		}
		_ = card.Close()
	}
	if !opened {
		return nil, failed
	}
	return entries, nil
}

// Sign finds the certificate again and signs digest, or data itself for Ed25519. The PIN is
// checked for every signature, even when the key would remember it.
func (c Cards) Sign(wanted *x509.Certificate, hash crypto.Hash, digest, data []byte, pin string) ([]byte, error) {
	readers, err := c.Readers()
	if err != nil {
		return nil, err
	}
	for _, reader := range readers {
		card, err := piv.Open(reader)
		if err != nil {
			continue
		}
		for _, slot := range slots() {
			certificate, err := card.Certificate(slot)
			if err != nil || !certificate.Equal(wanted) {
				continue
			}
			signature, err := sign(card, slot, wanted, hash, digest, data, pin)
			_ = card.Close()
			return signature, err
		}
		_ = card.Close()
	}
	return nil, ErrNotFound
}

func sign(
	card *piv.YubiKey, slot piv.Slot, certificate *x509.Certificate,
	hash crypto.Hash, digest, data []byte, pin string,
) ([]byte, error) {
	private, err := card.PrivateKey(slot, certificate.PublicKey, piv.KeyAuth{
		PIN:       pin,
		PINPolicy: piv.PINPolicyAlways,
	})
	if err != nil {
		return nil, err
	}
	signer, ok := private.(crypto.Signer)
	if !ok {
		return nil, errors.New("this key cannot sign")
	}
	var options crypto.SignerOpts = hash
	message := digest
	if _, edwards := certificate.PublicKey.(ed25519.PublicKey); edwards {
		options, message = crypto.Hash(0), data
	}
	signature, err := signer.Sign(rand.Reader, message, options)
	var wrong piv.AuthErr
	if errors.As(err, &wrong) {
		if wrong.Retries == 0 {
			return nil, ErrBlocked
		}
		return nil, &WrongPIN{Left: wrong.Retries}
	}
	return signature, err
}
