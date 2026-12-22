package runtime

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestVerifyPeer(t *testing.T) {
	pcr0 := bytes.Repeat([]byte{0xab}, 48)
	nsm := newFakeNSM(t).withPCRs(map[uint][]byte{0: pcr0})
	identity := &PeerIdentity{nsm: &nsmW{nsm: nsm}, key: testIdentityKey(1)}
	signedBy := func(key ed25519.PrivateKey) func(keyHash []byte) []byte {
		return func(keyHash []byte) []byte {
			return slices.Concat(keyHash, identity.publicKey(), ed25519.Sign(key, keyHash))
		}
	}
	anotherKeyHash := sha256.Sum256([]byte("another certificate key"))
	tests := []struct {
		name        string
		certificate func(t *testing.T) *x509.Certificate
		want        verification
	}{
		{
			name: "a certificate shows its enclave's PCR0 and identity",
			certificate: func(t *testing.T) *x509.Certificate {
				certificate, err := identity.Certificate()
				require.NoError(t, err)
				parsed, err := x509.ParseCertificate(certificate.Certificate[0])
				require.NoError(t, err)
				return parsed
			},
			want: verification{Peer: AttestedPeer{PCR0: pcr0, Identity: identity.publicKey()}},
		},
		{
			name: "the attestation names another key",
			certificate: func(t *testing.T) *x509.Certificate {
				return attestedCertificate(t, nsm, pcr0, func([]byte) []byte {
					return signedBy(identity.key)(anotherKeyHash[:])
				})
			},
			want: verification{Err: "the attestation names another certificate key"},
		},
		{
			name: "another identity signed the key",
			certificate: func(t *testing.T) *x509.Certificate {
				return attestedCertificate(t, nsm, pcr0, signedBy(testIdentityKey(2)))
			},
			want: verification{Err: "the identity key did not sign the certificate key"},
		},
		{
			name: "an enclave in debug mode attests a zero PCR0",
			certificate: func(t *testing.T) *x509.Certificate {
				return attestedCertificate(t, nsm, make([]byte, 48), signedBy(identity.key))
			},
			want: verification{Err: "the peer attests no PCR0"},
		},
		{
			name: "a certificate without an attestation",
			certificate: func(t *testing.T) *x509.Certificate {
				public, private, err := ed25519.GenerateKey(rand.Reader)
				require.NoError(t, err)
				template := &x509.Certificate{SerialNumber: big.NewInt(1)}
				der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
				require.NoError(t, err)
				parsed, err := x509.ParseCertificate(der)
				require.NoError(t, err)
				return parsed
			},
			want: verification{Err: "the certificate carries no attestation"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			peer, err := identity.VerifyPeer(test.certificate(t))
			require.Equal(t, test.want, verification{Peer: peer, Err: errorText(err)})
		})
	}
}

// verification is what VerifyPeer returned.
type verification struct {
	Peer AttestedPeer
	Err  string
}

func testIdentityKey(seed byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
}

// attestedCertificate has a fresh key and an attestation, by nsm measuring pcr0,
// of what userData makes of that key's hash.
func attestedCertificate(
	t *testing.T, nsm *fakeNSM, pcr0 []byte, userData func(keyHash []byte) []byte,
) *x509.Certificate {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	keyInfo, err := x509.MarshalPKIXPublicKey(public)
	require.NoError(t, err)
	keyHash := sha256.Sum256(keyInfo)
	document := nsm.attest(map[uint][]byte{0: pcr0}, time.Now(), userData(keyHash[:])).doc
	der, err := selfSignedCertificate(public, private, document)
	require.NoError(t, err)
	certificate, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return certificate
}
