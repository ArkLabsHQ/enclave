package client

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ArkLabsHQ/enclave/internal/signing"
	"github.com/fxamacker/cbor/v2"
	"github.com/hf/nitrite"
	"github.com/stretchr/testify/require"
)

// TestPinnedHTTPClient drives a real TLS handshake: a matching fingerprint
// reaches the handler; a mismatch fails closed before the request is sent.
func TestPinnedHTTPClient(t *testing.T) {
	var reached bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	sum := sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)
	goodHash := hex.EncodeToString(sum[:])

	// Match → handler runs.
	c, err := PinnedHTTPClient(goodHash, false)
	require.NoError(t, err)
	resp, err := c.Get(srv.URL)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.True(t, reached)

	// Mismatch → fail closed, handler NOT reached.
	reached = false
	bad, err := PinnedHTTPClient(strings.Repeat("cd", 32), false)
	require.NoError(t, err)
	_, err = bad.Get(srv.URL)
	require.ErrorContains(t, err, "TLS public-key fingerprint mismatch")
	require.False(t, reached, "handler must not run when the pin fails")
}

// fakeEnclave serves a COSE-skip attestation whose user_data carries attestedTLS,
// and records every non-attestation path it receives. mu guards the fields the
// handler reads, so a test can change the enclave's identity mid-run.
type fakeEnclave struct {
	mu          sync.Mutex
	pcr0Hex     string
	pcr16Hex    string             // first secret-PCR slot; omitted from the document when empty
	attestedTLS [32]byte           // tlsKeyHash embedded in user_data
	signingKey  ed25519.PrivateKey // attested and used to sign when asked; nil attests none
	tamper      bool               // alter the body after signing it
	relabel     int                // if set, the status sent instead of the one signed
	retime      bool               // send a timestamp other than the one signed
	omit        string             // a header to leave out of a signed response
	appPaths    []string
}

func (f *fakeEnclave) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/enclave/attestation" {
			nonceHex := r.URL.Query().Get("nonce")
			nonce, _ := hex.DecodeString(nonceHex)
			f.mu.Lock()
			pcr0, _ := hex.DecodeString(f.pcr0Hex)
			pcrs := map[uint][]byte{0: pcr0}
			if f.pcr16Hex != "" {
				pcrs[16], _ = hex.DecodeString(f.pcr16Hex)
			}
			signingPub := make([]byte, ed25519.PublicKeySize)
			if f.signingKey != nil {
				signingPub = f.signingKey.Public().(ed25519.PublicKey)
			}
			ud := testUserData(f.attestedTLS, signingPub)
			f.mu.Unlock()
			_, _ = w.Write([]byte(buildInsecureCOSEDoc(nitrite.Document{
				PCRs:     pcrs,
				Nonce:    nonce,
				UserData: ud,
			})))
			return
		}
		f.mu.Lock()
		f.appPaths = append(f.appPaths, r.URL.Path)
		f.mu.Unlock()
		body := []byte(`{"version":"test","previous_pcr0":"genesis"}`)
		status := http.StatusOK
		if r.URL.Path == "/redirect" {
			w.Header().Set("Location", "/enclave/v1/info")
			status = http.StatusSeeOther
		}
		if nonce := r.Header.Get(signNonceHeader); nonce != "" && f.signingKey != nil {
			rawNonce, err := hex.DecodeString(nonce)
			if err != nil || len(rawNonce) != signing.NonceSize {
				http.Error(w, "bad nonce", http.StatusBadRequest)
				return
			}
			reqBody, _ := io.ReadAll(r.Body)
			timestamp := time.Now()
			msg := signing.ResponseMessage(
				r.Method, signing.RequestTarget(r), rawNonce, timestamp, reqBody, status, body,
			)
			w.Header().Set(signatureHeader,
				base64.StdEncoding.EncodeToString(ed25519.Sign(f.signingKey, msg)))
			if f.retime {
				timestamp = timestamp.Add(-time.Hour)
			}
			w.Header().Set(timestampHeader, strconv.FormatInt(timestamp.UnixMilli(), 10))
			w.Header().Del(f.omit)
			if f.tamper {
				body = []byte(`{"version":"forged","previous_pcr0":"genesis"}`)
			}
			if f.relabel != 0 {
				status = f.relabel
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(body)
	})
}

func buildInsecureCOSEDoc(doc nitrite.Document) string {
	payload, _ := cbor.Marshal(&doc)
	env := struct {
		_           struct{} `cbor:",toarray"`
		Protected   []byte
		Unprotected cbor.RawMessage
		Payload     []byte
		Signature   []byte
	}{Protected: []byte{}, Unprotected: cbor.RawMessage{0xa0}, Payload: payload, Signature: []byte{}}
	out, _ := cbor.Marshal(&env)
	return base64.StdEncoding.EncodeToString(out)
}

// TestClientBootstrapPinSequencing is the headline #129 test: the live cert is
// pinned to the attested tlsKeyHash, and a mismatch blocks every app request.
func TestClientBootstrapPinSequencing(t *testing.T) {
	pcr0 := strings.Repeat("ab", 48)

	t.Run("match → app request allowed", func(t *testing.T) {
		fe := &fakeEnclave{pcr0Hex: pcr0}
		srv := httptest.NewTLSServer(fe.handler())
		defer srv.Close()
		fe.attestedTLS = sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)

		c, err := New(
			srv.URL,
			Options{ExpectedPCR0: pcr0, InsecureSkipCOSEVerify: true},
		)
		require.NoError(t, err)
		resp, err := c.Get(context.Background(), "/enclave/v1/info")
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		attest, err := c.VerifyAttestation(context.Background())
		require.NoError(t, err)
		require.Equal(t, 24*time.Hour, attest.MigrationCooldown)
		require.Empty(t, attest.MigrationTargetPCR0, "no migration pending")
		fe.mu.Lock()
		defer fe.mu.Unlock()
		require.Equal(t, []string{"/enclave/v1/info"}, fe.appPaths)
	})

	t.Run("mismatch → fail closed, no app request sent", func(t *testing.T) {
		fe := &fakeEnclave{pcr0Hex: pcr0}
		srv := httptest.NewTLSServer(fe.handler())
		defer srv.Close()
		// Attest a DIFFERENT cert than the one the server actually serves.
		for i := range fe.attestedTLS {
			fe.attestedTLS[i] = 0xCD
		}

		c, err := New(
			srv.URL,
			Options{ExpectedPCR0: pcr0, InsecureSkipCOSEVerify: true},
		)
		require.NoError(t, err)
		_, err = c.Get(context.Background(), "/enclave/v1/info")
		require.ErrorContains(t, err, "TLS public-key fingerprint mismatch")
		fe.mu.Lock()
		defer fe.mu.Unlock()
		require.Empty(t, fe.appPaths, "no app request must be sent on a pin mismatch")
	})
}

func TestClientIdentity(t *testing.T) {
	pcr0, anotherPCR0 := strings.Repeat("ab", 48), strings.Repeat("cd", 48)
	identity := ed25519.PublicKey(bytes.Repeat([]byte{7}, ed25519.PublicKeySize))
	identityDocument := append([]byte(identityPrefix), identity...)
	type outcome struct {
		Identity ed25519.PublicKey
		Err      string
	}
	tests := []struct {
		name         string
		expectedPCR0 string
		userData     []byte
		want         outcome
	}{
		{
			name:         "the attested identity key",
			expectedPCR0: pcr0,
			userData:     identityDocument,
			want:         outcome{Identity: identity},
		},
		{
			name:         "another image",
			expectedPCR0: anotherPCR0,
			userData:     identityDocument,
			want: outcome{
				Err: fmt.Sprintf("PCR0 mismatch: expected %s, got %s", anotherPCR0, pcr0),
			},
		},
		{
			name:         "an attestation of something else",
			expectedPCR0: pcr0,
			userData:     testUserData([sha256.Size]byte{1}, identity),
			want:         outcome{Err: "the enclave attests no identity key"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			attested, err := hex.DecodeString(pcr0)
			require.NoError(t, err)
			serveIdentity := func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/enclave/v1/identity" {
					http.NotFound(w, r)
					return
				}
				nonce, _ := hex.DecodeString(r.URL.Query().Get("nonce"))
				_, _ = w.Write([]byte(buildInsecureCOSEDoc(nitrite.Document{
					PCRs: map[uint][]byte{0: attested}, Nonce: nonce, UserData: test.userData,
				})))
			}
			srv := httptest.NewTLSServer(http.HandlerFunc(serveIdentity))
			defer srv.Close()
			c, err := New(srv.URL, Options{
				ExpectedPCR0: test.expectedPCR0, InsecureSkipCOSEVerify: true,
			})
			require.NoError(t, err)

			got, err := c.Identity(t.Context())

			require.Equal(t, test.want, outcome{Identity: got, Err: errorText(err)})
		})
	}
}

func TestNewRequiresHTTPSBaseURL(t *testing.T) {
	pcr0 := strings.Repeat("ab", 48)

	for _, raw := range []string{
		"http://1.2.3.4",
		"HTTP://1.2.3.4",
		"1.2.3.4:8443",
		"1.2.3.4",
		"//1.2.3.4",
		"/enclave",
		"https://",
		"",
		"ws://1.2.3.4",
	} {
		t.Run("reject "+raw, func(t *testing.T) {
			c, err := New(raw, Options{ExpectedPCR0: pcr0})
			require.ErrorContains(t, err, "https")
			require.Nil(t, c)
		})
	}

	for _, raw := range []string{
		"https://1.2.3.4",
		"https://enclave.example:8443/",
		"https://enclave.example",
	} {
		t.Run("accept "+raw, func(t *testing.T) {
			_, err := New(raw, Options{ExpectedPCR0: pcr0})
			require.NoError(t, err)
		})
	}
}

func TestPlaintextEndpointGetsNoRequest(t *testing.T) {
	pcr0 := strings.Repeat("ab", 48)
	fe := &fakeEnclave{pcr0Hex: pcr0}
	enclave := fe.handler()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		enclave.ServeHTTP(w, r)
	}))
	defer srv.Close()

	c, err := New(srv.URL, Options{ExpectedPCR0: pcr0, InsecureSkipCOSEVerify: true})
	require.ErrorContains(t, err, "https")
	require.Nil(t, c)
	require.Zero(t, hits.Load(), "nothing may be sent to a plaintext endpoint")
}

func TestDoRejectsPlaintextRequestURL(t *testing.T) {
	pcr0 := strings.Repeat("ab", 48)
	fe := &fakeEnclave{pcr0Hex: pcr0}
	srv := httptest.NewTLSServer(fe.handler())
	defer srv.Close()
	fe.attestedTLS = sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)

	victim := &fakeEnclave{pcr0Hex: pcr0}
	plain := httptest.NewServer(victim.handler())
	defer plain.Close()

	c, err := New(srv.URL, Options{ExpectedPCR0: pcr0, InsecureSkipCOSEVerify: true})
	require.NoError(t, err)
	req, err := http.NewRequest(http.MethodGet, plain.URL+"/orders", nil)
	require.NoError(t, err)
	_, err = c.Do(context.Background(), req)
	require.ErrorContains(t, err, "https")

	victim.mu.Lock()
	defer victim.mu.Unlock()
	require.Empty(t, victim.appPaths, "no application request may leave in plaintext")
}

func TestDoRejectsDowngradeRedirect(t *testing.T) {
	pcr0 := strings.Repeat("ab", 48)
	victim := &fakeEnclave{pcr0Hex: pcr0}
	plain := httptest.NewServer(victim.handler())
	defer plain.Close()

	fe := &fakeEnclave{pcr0Hex: pcr0}
	enclave := fe.handler()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/downgrade" {
			http.Redirect(w, r, plain.URL+"/orders", http.StatusFound)
			return
		}
		enclave.ServeHTTP(w, r)
	}))
	defer srv.Close()
	fe.attestedTLS = sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)

	c, err := New(srv.URL, Options{ExpectedPCR0: pcr0, InsecureSkipCOSEVerify: true})
	require.NoError(t, err)
	_, err = c.Get(context.Background(), "/downgrade")
	require.ErrorContains(t, err, "https")

	victim.mu.Lock()
	defer victim.mu.Unlock()
	require.Empty(t, victim.appPaths, "a downgrade redirect must not reach a plaintext host")
}

func TestManifestRequiresHTTPSBaseURL(t *testing.T) {
	pcr0 := strings.Repeat("ab", 48)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"base_url":"http://1.2.3.4","pcr0":%q}`, pcr0)
	}))
	defer srv.Close()

	_, err := FetchManifest(context.Background(), srv.URL)
	require.ErrorContains(t, err, "https")

	c, err := NewFromManifest(context.Background(), srv.URL, Options{})
	require.ErrorContains(t, err, "https")
	require.Nil(t, c)
}

func TestVerifyFailureKeepsPinAndCache(t *testing.T) {
	pcr0 := strings.Repeat("ab", 48)
	// The caller passes the pubkey hash; the enclave reports the PCR extended with it.
	pubkeyHash := bytes.Repeat([]byte{0x11}, sha256.Size)
	extended := sha512.Sum384(append(make([]byte, sha512.Size384), pubkeyHash...))
	goodPCR16 := hex.EncodeToString(extended[:])
	fe := &fakeEnclave{pcr0Hex: pcr0, pcr16Hex: goodPCR16}
	srv := httptest.NewTLSServer(fe.handler())
	defer srv.Close()
	fe.attestedTLS = sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)

	c, err := New(srv.URL, Options{
		ExpectedPCR0:           pcr0,
		ExpectedPCRs:           []string{hex.EncodeToString(pubkeyHash)},
		InsecureSkipCOSEVerify: true,
		CacheTTL:               time.Hour,
	})
	require.NoError(t, err)
	resp, err := c.Get(context.Background(), "/enclave/v1/info")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	verified, pin := c.cachedState, c.currentTLSHash()
	require.NotEmpty(t, pin)

	// Same build measurement, wrong secret PCR, different TLS identity.
	fe.mu.Lock()
	fe.pcr16Hex = strings.Repeat("22", sha512.Size384)
	fe.attestedTLS = sha256.Sum256([]byte("rejected enclave TLS key"))
	fe.mu.Unlock()

	_, err = c.VerifyAttestation(context.Background())
	require.ErrorContains(t, err, "PCR16 mismatch")
	require.Equal(t, pin, c.currentTLSHash(), "a failed verify must not move the pin")
	require.Same(t, verified, c.cachedState, "a failed verify must not drop the cache")

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := c.VerifyAttestation(context.Background())
			require.Error(t, err)
		}()
	}
	wg.Wait()
	require.Equal(t, pin, c.currentTLSHash(), "concurrent failed verifies must not move the pin")
	require.Same(t, verified, c.cachedState)

	resp, err = c.Get(context.Background(), "/enclave/v1/info")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
}

// TestSecretPCR pins the derivation to a real Nitro attestation: an enclave whose
// first static secret has this compressed public key reported this PCR16.
func TestSecretPCR(t *testing.T) {
	pubkey, err := hex.DecodeString(
		"0365ad0d169b0fec5c880e43535b3033de46e230252d017e50cb1d3e0b118bf189",
	)
	require.NoError(t, err)
	pubkeyHash := sha256.Sum256(pubkey)

	got, err := secretPCR(hex.EncodeToString(pubkeyHash[:]))
	require.NoError(t, err)
	require.Equal(t,
		"49365c2d0012b48ffaa58d97ab146cd920b13470c975891c27560ed846c7184d"+
			"997e29d9418ee989fc7ccc47cb72aea8",
		got,
	)

	// Anything other than a 32-byte hash, including the PCR value itself, is refused
	// when the client is built instead of failing every verify.
	for _, bad := range []string{got, "not hex", strings.Repeat("11", sha256.Size-1)} {
		_, err := New("https://enclave.example", Options{
			ExpectedPCR0: strings.Repeat("ab", 48),
			ExpectedPCRs: []string{bad},
		})
		require.ErrorContains(t, err, "ExpectedPCRs[0]")
	}
}

func TestClientSignedResponses(t *testing.T) {
	pcr0 := strings.Repeat("ab", 48)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize))

	postTo := func(t *testing.T, fe *fakeEnclave, path string) (*Response, error) {
		srv := httptest.NewTLSServer(fe.handler())
		t.Cleanup(srv.Close)
		fe.attestedTLS = sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)
		c, err := New(srv.URL, Options{
			ExpectedPCR0: pcr0, InsecureSkipCOSEVerify: true, SignedResponses: true,
		})
		require.NoError(t, err)
		return c.Post(context.Background(), path, strings.NewReader(`{"amount":10}`))
	}
	post := func(t *testing.T, fe *fakeEnclave) (*Response, error) {
		return postTo(t, fe, "/orders?x=1")
	}

	t.Run("leaves the caller's request unchanged", func(t *testing.T) {
		fe := &fakeEnclave{pcr0Hex: pcr0, signingKey: key}
		srv := httptest.NewTLSServer(fe.handler())
		t.Cleanup(srv.Close)
		fe.attestedTLS = sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)
		c, err := New(srv.URL, Options{
			ExpectedPCR0: pcr0, InsecureSkipCOSEVerify: true, SignedResponses: true,
		})
		require.NoError(t, err)
		req, err := http.NewRequest(http.MethodGet, srv.URL+"/orders", nil)
		require.NoError(t, err)
		_, err = c.Do(context.Background(), req)
		require.NoError(t, err)
		require.Empty(t, req.Header, "no nonce or Authorization added to the caller's request")
	})

	t.Run("signs a request built without a header map", func(t *testing.T) {
		fe := &fakeEnclave{pcr0Hex: pcr0, signingKey: key}
		srv := httptest.NewTLSServer(fe.handler())
		t.Cleanup(srv.Close)
		fe.attestedTLS = sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)
		c, err := New(srv.URL, Options{
			ExpectedPCR0: pcr0, InsecureSkipCOSEVerify: true, SignedResponses: true,
		})
		require.NoError(t, err)
		u, err := url.Parse(srv.URL + "/orders")
		require.NoError(t, err)
		req := &http.Request{Method: http.MethodGet, URL: u}
		resp, err := c.Do(context.Background(), req)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.Nil(t, req.Header, "the caller's request is left as it was")
	})

	t.Run("verifies a body a proxy compressed", func(t *testing.T) {
		fe := &fakeEnclave{pcr0Hex: pcr0, signingKey: key}
		enclave := fe.handler()
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rec := httptest.NewRecorder()
			enclave.ServeHTTP(rec, r)
			maps.Copy(w.Header(), rec.Header())
			if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
				w.WriteHeader(rec.Code)
				_, _ = w.Write(rec.Body.Bytes())
				return
			}
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(rec.Code)
			zw := gzip.NewWriter(w)
			_, _ = zw.Write(rec.Body.Bytes())
			_ = zw.Close()
		}))
		t.Cleanup(srv.Close)
		fe.attestedTLS = sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)
		c, err := New(srv.URL, Options{
			ExpectedPCR0: pcr0, InsecureSkipCOSEVerify: true, SignedResponses: true,
		})
		require.NoError(t, err)
		req, err := http.NewRequest(http.MethodGet, srv.URL+"/orders", nil)
		require.NoError(t, err)
		req.Header.Set("Accept-Encoding", "gzip") // would otherwise stop Go decompressing
		_, err = c.Do(context.Background(), req)
		require.NoError(t, err)
	})

	t.Run("a failed signature drops the cached attestation", func(t *testing.T) {
		fe := &fakeEnclave{pcr0Hex: pcr0, signingKey: key, tamper: true}
		srv := httptest.NewTLSServer(fe.handler())
		t.Cleanup(srv.Close)
		fe.attestedTLS = sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)
		c, err := New(srv.URL, Options{
			ExpectedPCR0: pcr0, InsecureSkipCOSEVerify: true, SignedResponses: true,
		})
		require.NoError(t, err)
		_, err = c.Get(context.Background(), "/orders")
		require.ErrorContains(t, err, "response signature (HTTP 200)")
		require.Nil(t, c.cachedState, "the next call must attest again")
	})

	t.Run("valid signature", func(t *testing.T) {
		resp, err := post(t, &fakeEnclave{pcr0Hex: pcr0, signingKey: key})
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)
	})

	t.Run("a redirect is returned, not followed", func(t *testing.T) {
		fe := &fakeEnclave{pcr0Hex: pcr0, signingKey: key}
		resp, err := postTo(t, fe, "/redirect")
		require.NoError(t, err)
		require.Equal(t, http.StatusSeeOther, resp.StatusCode)
		require.Equal(t, []string{"/redirect"}, fe.appPaths)
	})

	t.Run("a relabelled status fails", func(t *testing.T) {
		fe := &fakeEnclave{pcr0Hex: pcr0, signingKey: key, relabel: http.StatusOK}
		_, err := postTo(t, fe, "/redirect")
		require.ErrorContains(t, err, "missing or invalid X-Enclave-Signature")
	})

	t.Run("tampered body fails", func(t *testing.T) {
		_, err := post(t, &fakeEnclave{pcr0Hex: pcr0, signingKey: key, tamper: true})
		require.ErrorContains(t, err, "missing or invalid X-Enclave-Signature")
	})

	t.Run("a changed timestamp fails", func(t *testing.T) {
		_, err := post(t, &fakeEnclave{pcr0Hex: pcr0, signingKey: key, retime: true})
		require.ErrorContains(t, err, "missing or invalid X-Enclave-Signature")
	})

	t.Run("a missing header is named", func(t *testing.T) {
		for _, header := range []string{signatureHeader, timestampHeader} {
			_, err := post(t, &fakeEnclave{pcr0Hex: pcr0, signingKey: key, omit: header})
			require.ErrorContains(t, err, "missing or invalid "+header)
		}
	})

	// A proxy that changes what the enclave answers cannot pass the answer off
	// as the response to the request the client sent.
	t.Run("a response to another method, target or body fails", func(t *testing.T) {
		for name, mutate := range map[string]func(*http.Request){
			"method": func(r *http.Request) { r.Method = http.MethodPut },
			"path":   func(r *http.Request) { r.RequestURI, r.URL.Path = "/refunds?x=1", "/refunds" },
			"query":  func(r *http.Request) { r.RequestURI, r.URL.RawQuery = "/orders?x=2", "x=2" },
			"body": func(r *http.Request) {
				r.Body = io.NopCloser(strings.NewReader(`{"amount":1000}`))
			},
		} {
			fe := &fakeEnclave{pcr0Hex: pcr0, signingKey: key}
			enclave := fe.handler()
			srv := httptest.NewTLSServer(
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path != "/enclave/attestation" {
						mutate(r)
					}
					enclave.ServeHTTP(w, r)
				}),
			)
			t.Cleanup(srv.Close)
			fe.attestedTLS = sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)
			c, err := New(srv.URL, Options{
				ExpectedPCR0: pcr0, InsecureSkipCOSEVerify: true, SignedResponses: true,
			})
			require.NoError(t, err)
			_, err = c.Post(context.Background(), "/orders?x=1", strings.NewReader(`{"amount":10}`))
			require.ErrorContains(t, err, "missing or invalid X-Enclave-Signature", name)
		}
	})

	t.Run("no attested signing key fails before the request", func(t *testing.T) {
		fe := &fakeEnclave{pcr0Hex: pcr0}
		_, err := post(t, fe)
		require.ErrorContains(t, err, "attests no response signing key")
		require.Empty(t, fe.appPaths)
	})
}

// A TLS-terminating proxy may route attestation and app requests independently.
// The response must verify against the key from the expected image's attestation.
func TestClientSignedResponsesAcrossGenerations(t *testing.T) {
	currentKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize))
	previousKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{4}, ed25519.SeedSize))
	currentPCR0, previousPCR0 := strings.Repeat("ab", 48), strings.Repeat("cd", 48)

	for _, tc := range []struct {
		name    string
		pcr0    string
		key     ed25519.PrivateKey
		wantErr bool
	}{
		{name: "same generation replica", pcr0: currentPCR0, key: currentKey},
		{name: "predecessor", pcr0: previousPCR0, key: previousKey, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current := &fakeEnclave{pcr0Hex: currentPCR0, signingKey: currentKey}
			responder := &fakeEnclave{pcr0Hex: tc.pcr0, signingKey: tc.key}
			attestHandler, appHandler := current.handler(), responder.handler()
			proxy := httptest.NewTLSServer(
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/enclave/attestation" {
						attestHandler.ServeHTTP(w, r)
						return
					}
					appHandler.ServeHTTP(w, r)
				}),
			)
			t.Cleanup(proxy.Close)
			// The enclave's attested TLS key differs from the proxy's certificate.
			current.attestedTLS = sha256.Sum256([]byte("current enclave TLS key"))
			insecureTLS := true
			c, err := New(proxy.URL, Options{
				ExpectedPCR0:           currentPCR0,
				InsecureTLS:            &insecureTLS,
				InsecureSkipCOSEVerify: true,
				SignedResponses:        true,
			})
			require.NoError(t, err)

			resp, err := c.Get(context.Background(), "/orders")
			if tc.wantErr {
				require.ErrorContains(t, err, "missing or invalid X-Enclave-Signature")
				require.Nil(t, resp)
			} else {
				require.NoError(t, err)
				require.Equal(t, http.StatusOK, resp.StatusCode)
			}
			require.Equal(t, []string{"/orders"}, responder.appPaths)
			require.Empty(t, current.appPaths)
		})
	}
}

// errorText is err's message, or "" for nil.
func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
