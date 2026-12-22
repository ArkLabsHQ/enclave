package runtime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"slices"
)

const (
	identityPrefix = "identity:"
	// peerUserDataSize is a certificate key's hash, the identity key and its signature.
	peerUserDataSize = sha256.Size + ed25519.PublicKeySize + ed25519.SignatureSize
)

// attestationExtension holds a peer certificate's attestation document. Go cannot
// parse a full UUID under 2.25, so a random 31-bit number follows it.
var attestationExtension = asn1.ObjectIdentifier{2, 25, 1925066147}

// AttestedPeer is what a verified peer certificate shows of the enclave holding it.
type AttestedPeer struct {
	PCR0     []byte
	Identity ed25519.PublicKey
}

// PeerIdentity proves to other enclaves, over TLS, which deployment this is.
type PeerIdentity struct {
	nsm NSM
	key ed25519.PrivateKey
}

// Certificate returns a TLS certificate with a fresh key, which this enclave
// attests and its identity key signs.
func (p *PeerIdentity) Certificate() (tls.Certificate, error) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyInfo, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyHash := sha256.Sum256(keyInfo)
	document, _, err := p.nsm.BuildAttestationDocument(WithUserData(slices.Concat(
		keyHash[:], p.publicKey(), ed25519.Sign(p.key, keyHash[:]),
	)))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("attest the certificate key: %w", err)
	}
	certificate, err := selfSignedCertificate(public, private, document)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{certificate}, PrivateKey: private}, nil
}

// VerifyPeer checks that an enclave attested the certificate's key and that its
// identity key signed it, and returns that enclave's PCR0 and identity.
func (p *PeerIdentity) VerifyPeer(certificate *x509.Certificate) (AttestedPeer, error) {
	index := slices.IndexFunc(certificate.Extensions, func(extension pkix.Extension) bool {
		return extension.Id.Equal(attestationExtension)
	})
	if index < 0 {
		return AttestedPeer{}, errors.New("the certificate carries no attestation")
	}
	result, err := p.nsm.VerifyAttestationDocument(
		base64.StdEncoding.EncodeToString(certificate.Extensions[index].Value), nil,
	)
	if err != nil {
		return AttestedPeer{}, err
	}
	pcr0 := result.Document.PCRs[0]
	// An enclave in debug mode attests zeros, whatever it runs.
	if bytes.Equal(pcr0, make([]byte, len(pcr0))) {
		return AttestedPeer{}, errors.New("the peer attests no PCR0")
	}
	userData := result.Document.UserData
	if len(userData) != peerUserDataSize {
		return AttestedPeer{}, fmt.Errorf(
			"the peer attests %d bytes of user data, not %d", len(userData), peerUserDataSize,
		)
	}
	keyHash := sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
	if !bytes.Equal(userData[:sha256.Size], keyHash[:]) {
		return AttestedPeer{}, errors.New("the attestation names another certificate key")
	}
	identity := ed25519.PublicKey(userData[sha256.Size : sha256.Size+ed25519.PublicKeySize])
	if !ed25519.Verify(identity, keyHash[:], userData[sha256.Size+ed25519.PublicKeySize:]) {
		return AttestedPeer{}, errors.New("the identity key did not sign the certificate key")
	}
	return AttestedPeer{PCR0: pcr0, Identity: identity}, nil
}

func (p *PeerIdentity) publicKey() ed25519.PublicKey {
	return p.key.Public().(ed25519.PublicKey)
}

// identityUserData is what the identity endpoint attests.
func (p *PeerIdentity) identityUserData(context.Context) ([]byte, error) {
	return append([]byte(identityPrefix), p.publicKey()...), nil
}

// selfSignedCertificate carries document. Peers check the document, not the
// certificate's signature or dates.
func selfSignedCertificate(
	public ed25519.PublicKey, private ed25519.PrivateKey, document []byte,
) ([]byte, error) {
	template := &x509.Certificate{
		SerialNumber:    big.NewInt(1),
		ExtraExtensions: []pkix.Extension{{Id: attestationExtension, Value: document}},
	}
	return x509.CreateCertificate(rand.Reader, template, template, public, private)
}
