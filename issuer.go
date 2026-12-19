package oauthx

import (
	"context"
	"fmt"
	"time"

	"github.com/go-jose/go-jose/v4"
)

type IssuedToken interface {
	// GetIssuer return 'iss' claim from token
	GetIssuer(ctx context.Context) string
	GetRawSignedJWT(ctx context.Context) string
}

type IssuedTokenExtra interface {
	SetSignature(ctx context.Context, sig jose.Signature) error
}

// Issuer represent an Authorization Server
type Issuer struct {
	iss        string
	defaultAlg []string
	keySet     JWKSet
	wk         *WellKnownConfiguration
	clockSkew  time.Duration
}

type IssuerOption func(iss *Issuer)

func WithIssuerID(issuer string) IssuerOption {
	return func(iss *Issuer) {
		iss.iss = issuer

	}
}

func WithIssuerMetadata(wk *WellKnownConfiguration) IssuerOption {
	return func(iss *Issuer) {
		iss.wk = wk

	}
}

func WithIssuerAlg(algs []string) IssuerOption {
	return func(iss *Issuer) {
		iss.defaultAlg = algs

	}
}

func WithJWKSet(jwkset JWKSet) IssuerOption {
	return func(iss *Issuer) {
		iss.keySet = jwkset

	}
}

// WithClockSkew allowed clock skew for token validation of
// time related claims 'iat', 'exp', 'nbf' when applicable
func WithClockSkew(skew time.Duration) IssuerOption {
	return func(iss *Issuer) {
		iss.clockSkew = skew
	}
}

func NewIssuer(opts ...IssuerOption) *Issuer {

	iss := &Issuer{}

	for _, fn := range opts {
		fn(iss)

	}

	return iss
}

// ValidateIssuer validate 'iss' claims
func (i *Issuer) ValidateIssuer(ctx context.Context, token IssuedToken) error {
	tokenIss := token.GetIssuer(ctx)
	if i.iss != tokenIss {
		return fmt.Errorf("issuer-validation: invalid 'iss' expected '%s' got '%s'",
			i.iss,
			tokenIss,
		)
	}
	return nil
}

// ValidateSignature token signature
func (i *Issuer) ValidateSignature(ctx context.Context, token IssuedToken, alternativeAlgs ...string) error {
	algs, err := i.GetSignatureAlg(ctx, token, alternativeAlgs...)
	if err != nil {
		return err
	}

	jws, err := jose.ParseSigned(token.GetRawSignedJWT(ctx), algs)
	if err != nil {
		return fmt.Errorf("issuer-validation: signature validation malformed jwt: %w", err)
	}

	// assert only one signature
	if len(jws.Signatures) != 1 {
		return fmt.Errorf("issuer-validation: signature validation invalid signature nbr %d expected 1", len(jws.Signatures))
	}

	err = i.keySet.VerifySignature(ctx, jws)
	if err != nil {
		return fmt.Errorf("issuer-validation: signature validation %w", err)
	}

	extra, ok := token.(IssuedTokenExtra)
	if !ok {
		return nil
	}

	return extra.SetSignature(ctx, jws.Signatures[0])
}

func (i *Issuer) GetSignatureAlg(ctx context.Context, token IssuedToken, alternativeAlgs ...string) (algs []jose.SignatureAlgorithm, err error) {

	for _, a := range alternativeAlgs {
		algs = append(algs, jose.SignatureAlgorithm(a))
	}

	for _, a := range i.defaultAlg {
		algs = append(algs, jose.SignatureAlgorithm(a))
	}

	return algs, nil

}

func (i *Issuer) GetClockSkew() time.Duration {
	return i.clockSkew
}
