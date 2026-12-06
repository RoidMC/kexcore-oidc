package protocol_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/go-openapi/testify/v2/assert"
	"github.com/go-openapi/testify/v2/require"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"

	"github.com/roidmc/kexcore-oidc/v3/pkg/protocol"
)

// matrixKey mirrors an entry of a JWKS: the public key plus the algorithm
// it is allowed to verify.
type matrixKey struct {
	alg jwa.SignatureAlgorithm
	pub jwk.Key
}

// matrixKeySet implements protocol.KeySet the way a real JWKS backed
// keyset does: it reads kid/alg from the JWS header and resolves the key.
type matrixKeySet struct {
	keys map[string]matrixKey
}

func (s matrixKeySet) VerifySignature(ctx context.Context, rawToken []byte) (payload []byte, err error) {
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	jwsMsg, err := jws.Parse(rawToken)
	if err != nil {
		return nil, err
	}
	kid, _ := protocol.GetKeyIDAndAlg(jwsMsg)
	key, ok := s.keys[kid]
	if !ok {
		return nil, fmt.Errorf("no key for kid %q", kid)
	}
	return jws.Verify(rawToken, jws.WithKey(key.alg, key.pub))
}

// TestSignatureAlgorithmMatrix covers the full sign/verify round trip for
// every algorithm the project may be configured with. It exists because
// jwx v4.7.2 refactored RSA/ECDSA dispatch and public key conversion, the
// two code paths this project relies on for token verification.
func TestSignatureAlgorithmMatrix(t *testing.T) {
	cases := []struct {
		kid string
		alg jwa.SignatureAlgorithm
	}{
		{kid: "rs256", alg: jwa.RS256()},
		{kid: "ps256", alg: jwa.PS256()},
		{kid: "es256", alg: jwa.ES256()},
		{kid: "es384", alg: jwa.ES384()},
		{kid: "es512", alg: jwa.ES512()},
		{kid: "eddsa", alg: jwa.EdDSA()},
	}

	for _, tc := range cases {
		t.Run(tc.kid, func(t *testing.T) {
			priv := newSigningKey(t, tc.alg, tc.kid)

			// Go through JSON so the public key is obtained the same way a
			// JWKS endpoint would hand it out.
			raw, err := json.Marshal(priv)
			require.NoError(t, err)
			parsed, err := jwk.ParseKey(raw)
			require.NoError(t, err)

			pub, err := parsed.PublicKey()
			require.NoError(t, err)

			payload := []byte(`{"sub":"alg-matrix"}`)
			signed, err := jws.Sign(payload, jws.WithKey(tc.alg, parsed))
			require.NoError(t, err)

			jwsMsg, err := jws.Parse(signed)
			require.NoError(t, err)
			kid, algName := protocol.GetKeyIDAndAlg(jwsMsg)
			assert.Equal(t, tc.kid, kid)
			assert.Equal(t, tc.alg.String(), algName)

			got, err := matrixKeySet{keys: map[string]matrixKey{
				tc.kid: {alg: tc.alg, pub: pub},
			}}.VerifySignature(context.Background(), signed)
			require.NoError(t, err)
			assert.Equal(t, payload, got)

			// A different key of the same type must not verify the signature.
			otherPub, err := newSigningKey(t, tc.alg, tc.kid).PublicKey()
			require.NoError(t, err)
			_, err = matrixKeySet{keys: map[string]matrixKey{
				tc.kid: {alg: tc.alg, pub: otherPub},
			}}.VerifySignature(context.Background(), signed)
			assert.Error(t, err)
		})
	}
}

func newSigningKey(t *testing.T, alg jwa.SignatureAlgorithm, kid string) jwk.Key {
	t.Helper()

	var raw any
	var err error
	switch alg.String() {
	case jwa.RS256().String(), jwa.PS256().String():
		raw, err = rsa.GenerateKey(rand.Reader, 2048)
	case jwa.ES256().String():
		raw, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case jwa.ES384().String():
		raw, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case jwa.ES512().String():
		raw, err = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case jwa.EdDSA().String():
		_, raw, err = ed25519.GenerateKey(rand.Reader)
	default:
		t.Fatalf("unsupported algorithm %q", alg.String())
	}
	require.NoError(t, err)

	key, err := jwk.Import[jwk.Key](raw)
	require.NoError(t, err)
	require.NoError(t, key.Set(jwk.KeyIDKey, kid))
	return key
}
