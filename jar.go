package oauthx

import (
	"fmt"
	"maps"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/vdbulcke/assert"
)

func (c *OAuthClient) PlumbingGenerateRFC9101RequestJwt(claims map[string]any, extraHeaderFields ...*HeaderField) (string, error) {
	assert.NotNil(c.privateKey, assert.Panic, "rfc9101: private key required for generating 'request' JAR")

	jwtClaims := jwt.MapClaims{}

	jwtClaims["exp"] = jwt.NewNumericDate(time.Now().Add(c.rfc9101JarJwtTTL))
	jwtClaims["iat"] = jwt.NewNumericDate(time.Now())
	jwtClaims["nbf"] = jwt.NewNumericDate(time.Now())

	// rfc9101
	// The value of "aud" should be the value of
	// the authorization server (AS) "issuer", as defined in RFC 8414
	// [RFC8414].
	jwtClaims["aud"] = c.issuer.wk.Issuer
	jwtClaims["iss"] = c.ClientId

	jti := assert.Must(RandString(10))
	jwtClaims["jti"] = jti

	// add extra claims
	maps.Copy(jwtClaims, claims)

	signedJwt, err := c.privateKey.SignJWT(jwtClaims, extraHeaderFields...)
	if err != nil {
		return "", fmt.Errorf("rfc9101: %w", err)
	}

	return signedJwt, nil
}
