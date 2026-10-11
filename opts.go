package oauthx

import (
	"encoding/json"
	"net/url"
	"slices"
	"strings"

	"github.com/vdbulcke/assert"
)

const (
	TokenTypeAccessToken            = "access_token"
	TokenTypeRefreshToken           = "refresh_token"
	TokenTypeIdentifierAccessToken  = "urn:ietf:params:oauth:token-type:access_token"
	TokenTypeIdentifierRefreshToken = "urn:ietf:params:oauth:token-type:refresh_token"
	TokenTypeIdentifierIDToken      = "urn:ietf:params:oauth:token-type:id_token"
	TokenTypeIdentifierSAML1        = "urn:ietf:params:oauth:token-type:saml1"
	TokenTypeIdentifierSAML2        = "urn:ietf:params:oauth:token-type:saml2"
)

type OAuthContext struct {
	ClientId         string `json:"client_id"`
	Nonce            string `json:"nonce"`
	State            string `json:"state"`
	PKCECodeVerifier string `json:"code_verifier"`
	Scope            string `json:"scope"`
	AcrValues        string `json:"acr_values"`
	RedirectUri      string `json:"redirect_uri"`

	WithRFC9126Par                        bool
	WithRFC9101Request                    bool
	WithStrictRequiredAuthorizationParams bool
	LegacyRFC9101RequestJwtTyp            bool
}

// OAuthOption a OAuth2 request
// parameter option
type OAuthOption interface {
	// SetValue set querystring paramater
	SetValue(url.Values)
	// SetClaim set RFC9101 'request' jwt claim
	SetClaim(map[string]any)
	// SetRequestContext save option in request context
	SetRequestContext(oauthCtx *OAuthContext)
}

type withParOtp struct{}

func (p withParOtp) SetValue(_ url.Values)     {}
func (p withParOtp) SetClaim(_ map[string]any) {}
func (p withParOtp) SetRequestContext(oauthCtx *OAuthContext) {
	oauthCtx.WithRFC9126Par = true
}

type withRequestOpt struct{}

func (p withRequestOpt) SetValue(_ url.Values)     {}
func (p withRequestOpt) SetClaim(_ map[string]any) {}
func (p withRequestOpt) SetRequestContext(oauthCtx *OAuthContext) {
	oauthCtx.WithRFC9101Request = true
}

type withStrictRequestOpt struct {
	paramsToKeep []string
}

func (p withStrictRequestOpt) SetValue(m url.Values) {

	for k, _ := range m {
		// remove all param keys that are not
		// in the keep list
		if !slices.Contains(p.paramsToKeep, k) {
			delete(m, k)
		}
	}
}

func (p withStrictRequestOpt) SetClaim(_ map[string]any) {}
func (p withStrictRequestOpt) SetRequestContext(oauthCtx *OAuthContext) {
	oauthCtx.WithRFC9101Request = true
}

type withLegacyRequestJwtTypOpt struct{}

func (p withLegacyRequestJwtTypOpt) SetValue(_ url.Values)     {}
func (p withLegacyRequestJwtTypOpt) SetClaim(_ map[string]any) {}
func (p withLegacyRequestJwtTypOpt) SetRequestContext(oauthCtx *OAuthContext) {
	oauthCtx.LegacyRFC9101RequestJwtTyp = true
}

type setParamAndClaim struct{ k, v string }

func (p setParamAndClaim) SetValue(m url.Values)     { m.Set(p.k, p.v) }
func (p setParamAndClaim) SetClaim(m map[string]any) { m[p.k] = p.v }
func (p setParamAndClaim) SetRequestContext(oauthCtx *OAuthContext) {
	switch p.k {
	case "client_id":
		oauthCtx.ClientId = p.v
	case "redirect_uri":
		oauthCtx.RedirectUri = p.v
	case "nonce":
		oauthCtx.Nonce = p.v
	case "state":
		oauthCtx.State = p.v
	case "scope":
		oauthCtx.Scope = p.v
	case "acr_values":
		oauthCtx.AcrValues = p.v

	}
}

type strictRequiredAuthorizationParameter struct{}

func (p strictRequiredAuthorizationParameter) SetValue(_ url.Values)     {}
func (p strictRequiredAuthorizationParameter) SetClaim(_ map[string]any) {}
func (p strictRequiredAuthorizationParameter) SetRequestContext(oauthCtx *OAuthContext) {
	oauthCtx.WithStrictRequiredAuthorizationParams = true
}

type setParam struct{ k, v string }

func (p setParam) SetValue(m url.Values)                    { m.Set(p.k, p.v) }
func (p setParam) SetClaim(m map[string]any)                {}
func (p setParam) SetRequestContext(oauthCtx *OAuthContext) {}

type setMultiValueParam struct{ k, v string }

func (p setMultiValueParam) SetValue(m url.Values) { m.Add(p.k, p.v) }
func (p setMultiValueParam) SetClaim(m map[string]any) {
	value, found := m[p.k]
	if !found {
		// single value item
		// as JSON string
		// For example used for
		// audience or resource indicator
		m[p.k] = p.v
		return
	}

	switch existing := value.(type) {
	case string:
		values := []string{existing}
		values = append(values, p.v)

		// replace key in map
		m[p.k] = values

	case []string:
		existing = append(existing, p.v)
		m[p.k] = existing

	}
	// default: should it panic here ?

}
func (p setMultiValueParam) SetRequestContext(oauthCtx *OAuthContext) {}

type setJSONParam struct {
	k string
	v any
}

func (p setJSONParam) SetValue(m url.Values) {

	payload := assert.Must(json.Marshal(p.v))

	m.Set(p.k, string(payload))
}

func (p setJSONParam) SetClaim(m map[string]any) {
	m[p.k] = p.v
}

func (p setJSONParam) SetRequestContext(oauthCtx *OAuthContext) {}

type setClaimsOnly struct {
	k string
	v any
}

func (p setClaimsOnly) SetValue(m url.Values) {}

func (p setClaimsOnly) SetClaim(m map[string]any) {
	m[p.k] = p.v
}

func (p setClaimsOnly) SetRequestContext(oauthCtx *OAuthContext) {}

// SetOAuthJSONParam when passed at parameter
// the value is json.Unmarshall as a string, but when
// parameter key is passed in request jwt it is kept as json object
func SetOAuthJSONParam(key string, value any) OAuthOption {
	return setJSONParam{key, value}
}

// SetOAuthParamOnly set parameter key/value only
// as parameter (and not in the request jwt)
func SetOAuthParamOnly(key, value string) OAuthOption {
	return setParam{key, value}
}

// SetOAuthClaimOnly set parameter key/value only in
// request jwt (see [oauthx.WithGeneratedRequestJWT])
//
// ONLY for [oauthx.AuthZRequest]
func SetOAuthClaimOnly(key string, value any) OAuthOption {
	return setClaimsOnly{k: key, v: value}
}

// WithPushedAuthorizationRequest rfc9126 make authorization request via
// pushed authorization endpoint, and use the 'request_uri' , 'client_id'
// for the authorization_endpoint
//
// ONLY for [oauthx.AuthZRequest]
func WithPushedAuthorizationRequest() OAuthOption {
	return withParOtp{}
}

// WithGeneratedRequestJWT rfc9101 generate the 'request'
// jwt parameter inluding the claims defined with
// the SetClaim() function from the [oauthx.OAuthOption] interface
//
// NOTE: keep eventual duplicated parameters as querystring
// and jwt claim. See [oauthx.WithGeneratedRequestJWTOnly] and
// [oauthx.WithStrictRequiredAuthorizationParams] as other related options
//
// ONLY for [oauthx.AuthZRequest].
func WithGeneratedRequestJWT() OAuthOption {
	return withRequestOpt{}
}

// WithGeneratedRequestJWTOnly rfc9101 generate the 'request'
// jwt parameter inluding the claims defined with
// the SetClaim() function from the [oauthx.OAuthOption] interface.
//
// AND will remove all other previsouly set parameter not
// in the keep list. use []string{} to remove all param other
// than authentication paramater and the 'request='.
//
// See [oauthx.WithStrictRequiredAuthorizationParams] and
// [oauthx.WithGeneratedRequestJWT] as other related options
//
// ONLY for [oauthx.AuthZRequest]
func WithGeneratedRequestJWTOnly(keep ...string) OAuthOption {
	return withStrictRequestOpt{
		paramsToKeep: keep,
	}
}

// WithLegacyRequestJWTType set the jwt header
// to 'typ': 'JWT' in rfc9101 generated request jwt.
// Instead of the default 'typ': 'oauth-authz-req+jwt'
func WithLegacyRequestJWTHeaderType() OAuthOption {
	return withLegacyRequestJwtTypOpt{}
}

// WithStrictRequiredAuthorizationParams
//
// Use this option with [oauthx.WithPushedAuthorizationRequest] or
// [oauthx.WithStrictGeneratedRequestJWT] to still include the following
// required oauth2/oidc paramater on the authorization endpoint, alongside
// 'request=' or 'request_uri=' parameter.
//
// RCF6749 (OAuth2 ) and OIDC standard
// requires mandatory parameter present
// RCF6749 Section 4.1.1
//   - response_type
//   - client_id
//
// openid core spec:
//   - scope (MUST includes 'openid')
//   - redirect_uri
func WithStrictRequiredAuthorizationParams() OAuthOption {
	return strictRequiredAuthorizationParameter{}
}

// SetOAuthParam set key/value as both query parameter
// and claims in the request jwt (see [oauthx.WithGeneratedRequestJWT]).
//
// This also stores in the value in the [oauthx.OAuthContext] for the following key:
//   - "client_id"
//   - "redirect_uri"
//   - "nonce"
//   - "state"
//   - "scope"
//   - "acr_values"
//
// When used for [oauthx.AuthZRequest]
func SetOAuthParam(key, value string) OAuthOption {
	return setParamAndClaim{key, value}
}

// SetMultiValueOAuthParam set multivalue param, as repeated query param
// or for request JWT as JSON string for single value or array of string
// for multi values
func SetMultiValueOAuthParam(key, value string) OAuthOption {
	return setMultiValueParam{key, value}
}

// ResponseTypeCodeOpt set response_type=code in both param and request jwt
func ResponseTypeCodeOpt() OAuthOption {
	return SetOAuthParam("response_type", "code")
}

// ClientIdOpt set 'client_id=' parameter in parameter
// in request jwt as claims, and in [oauthx.OAuthContext]
func ClientIdOpt(clientId string) OAuthOption {
	return SetOAuthParam("client_id", clientId)
}

// SetStateOpt set 'state=' parameter in parameter
// in request jwt as claims, and in [oauthx.OAuthContext]
func SetStateOpt(state string) OAuthOption {
	return SetOAuthParam("state", state)
}

// StateOpt generate a new state and set 'state=' parameter in parameter
// in request jwt as claims, and in [oauthx.OAuthContext]
func StateOpt() OAuthOption {
	return SetOAuthParam("state", NewState(12))
}

// RedirectUriOpt set 'redirect_uri=' parameter in parameter
// in request jwt as claims, and in [oauthx.OAuthContext]
func RedirectUriOpt(redirectUri string) OAuthOption {
	return SetOAuthParam("redirect_uri", redirectUri)
}

// ScopeOpt format scopes as a space separated string
// set 'scope=' parameter in parameter
// in request jwt as claims, and in [oauthx.OAuthContext]
func ScopeOpt(scopes ...string) OAuthOption {
	return SetOAuthParam("scope", strings.Join(scopes, " "))
}

// AcrValuesOpt format acrValues as a space separated string
// set 'acr_values=' parameter in parameter
// in request jwt as claims, and in [oauthx.OAuthContext]
func AcrValuesOpt(acrValues []string) OAuthOption {
	return SetOAuthParam("acr_values", strings.Join(acrValues, " "))
}

// UILocalesOpt format uiLocales as a space separated string
// set 'ui_locales=' parameter in parameter
// in request jwt as claims, and in [oauthx.OAuthContext]
func UILocalesOpt(uiLocales []string) OAuthOption {
	return SetOAuthParam("ui_locales", strings.Join(uiLocales, " "))
}

// SetNonceOpt set 'nonce=' parameter in parameter
// in request jwt as claims, and in [oauthx.OAuthContext]
func SetNonceOpt(nonce string) OAuthOption {
	return SetOAuthParam("nonce", nonce)
}

// NonceOpt generate and set 'nonce=' parameter in parameter
// in request jwt as claims, and in [oauthx.OAuthContext]
func NonceOpt() OAuthOption {
	return SetOAuthParam("nonce", NewNonce(12))
}

// RFC9101RequestOpt set rfc9101 'request' jwt as parameter only
//
// CANNOT be used with [oauthx.WithGeneratedRequestJWT]
func RFC9101RequestOpt(token string) OAuthOption {
	return SetOAuthParamOnly("request", token)
}

func PlumbingRequestUriOpt(requestUri string) OAuthOption {
	return setParam{k: "request_uri", v: requestUri}
}

// TODO: claims, RFC9396 authorization_details, prompt login/consent

// AuthorizationCodeGrantTypeOpt set 'grant_type=authorization_code' as
// parameter and request jwt claims
func AuthorizationCodeGrantTypeOpt() OAuthOption {
	return GrantTypeOpt("authorization_code")
}

// GrantTypeOpt set 'grant_type=' as
// parameter and request jwt claims
func GrantTypeOpt(grant string) OAuthOption {
	return SetOAuthParam("grant_type", grant)
}

// RefreshTokenGrantTypeOpt set 'grant_type=refresh_token' parameter
func RefreshTokenGrantTypeOpt() OAuthOption {
	return GrantTypeOpt("refresh_token")
}

// ClientCredentialsGrantTypeOpt set 'grant_type=client_credentials' parameter
func ClientCredentialsGrantTypeOpt() OAuthOption {
	return GrantTypeOpt("client_credentials")
}

// RefreshTokenOpt set 'refresh_token=' parameter
func RefreshTokenOpt(token string) OAuthOption {
	return SetOAuthParamOnly("refresh_token", token)
}

// CodeOpt set 'code=' parameter
func CodeOpt(code string) OAuthOption {
	return SetOAuthParam("code", code)
}

// TokenOpt set 'token=' parameter
func TokenOpt(token string) OAuthOption {
	return SetOAuthParamOnly("token", token)
}

// TokenTypeHintOpt set 'token_type_hint=' parameter
func TokenTypeHintOpt(tokenType string) OAuthOption {
	return SetOAuthParamOnly("token_type_hint", tokenType)
}

// IdTokenHintOpt set 'id_token_hint=' parameter
// for OIDC RP Initiated Logout
func IdTokenHintOpt(idToken string) OAuthOption {
	return SetOAuthParamOnly("id_token_hint", idToken)
}

// LogoutHintOpt set 'logout_hint=' parameter
func LogoutHintOpt(hint string) OAuthOption {
	return SetOAuthParamOnly("logout_hint", hint)
}

// LogoutHintOpt set 'post_logout_redirect_uri=' parameter
// for OIDC RP Initiated Logout
func PostLogoutRedirectUriOpt(uri string) OAuthOption {
	return SetOAuthParamOnly("post_logout_redirect_uri", uri)
}

// 5.5.  Requesting Claims using the "claims" Request Parameter
//
//	OpenID Connect defines the following Authorization Request parameter
//	to enable requesting individual Claims and specifying parameters that
//	apply to the requested Claims:
//
//	claims
//	   OPTIONAL.  This parameter is used to request that specific Claims
//	   be returned.  The value is a JSON object listing the requested
//	   Claims.
//
// The "claims" Authentication Request parameter requests that specific
// Claims be returned from the UserInfo Endpoint and/or in the ID Token.
// It is represented as a JSON object containing lists of Claims being
// requested from these locations.  Properties of the Claims being
// requested MAY also be specified.
//
// claim parameter is passed using [oauthx.SetOAuthJSONParam]
func ClaimsParameterOpt(claims *OpenIdRequestedClaimsParam) OAuthOption {
	return SetOAuthJSONParam("claims", claims)
}

// AuthorizationDetailsParamaterOpt add rfc9396 'authorization_details=' parameter
// as a JSON parameter.
//
// JSON will be stringify if passed as query string parameter, and kept as JSON object
// in request= jwt
func AuthorizationDetailsParamaterOpt(authDetails AuthorizationDetails) OAuthOption {
	return SetOAuthJSONParam("authorization_details", authDetails)
}

// TokenExchangeGrantTypeOpt add rfc8693 urn:ietf:params:oauth:grant-type:token-exchange
// grant_type
func TokenExchangeGrantTypeOpt() OAuthOption {
	return GrantTypeOpt("urn:ietf:params:oauth:grant-type:token-exchange")
}

// AudienceOpt set 'audience' param
func AudienceOpt(aud string) OAuthOption {
	return SetMultiValueOAuthParam("audience", aud)
}

// RequestedTokenTypeOpt  rfc8693 'requested_token_type' param
//
// requested_token_type
//
//	OPTIONAL.  An identifier, as described in Section 3, for the type
//	of the requested security token.  If the requested type is
//	unspecified, the issued token type is at the discretion of the
//	authorization server and may be dictated by knowledge of the
//	requirements of the service or resource indicated by the
//	"resource" or "audience" parameter.
func RequestedTokenTypeOpt(requestTokenType string) OAuthOption {
	return SetOAuthParam("requested_token_type", requestTokenType)
}

// SubjectTokenOpt rfc8693 'subject_token' param
//
// subject_token
//
//	REQUIRED.  A security token that represents the identity of the
//	party on behalf of whom the request is being made.  Typically, the
//	subject of this token will be the subject of the security token
//	issued in response to the request.
func SubjectTokenOpt(subjectToken string) OAuthOption {
	return SetOAuthParam("subject_token", subjectToken)
}

// SubjectTokenTypeOpt rfc8693 'subject_token_type' param
//
// subject_token_type
//
//	REQUIRED.  An identifier, as described in Section 3, that
//	indicates the type of the security token in the "subject_token"
//	parameter.
func SubjectTokenTypeOpt(subjectTokenType string) OAuthOption {
	return SetOAuthParam("subject_token_type", subjectTokenType)
}

// ActorTokenOpt rfc8693 'actor_token' param
//
// actor_token
//
//	OPTIONAL.  A security token that represents the identity of the
//	acting party.  Typically, this will be the party that is
//	authorized to use the requested security token and act on behalf
//	of the subject.
func ActorTokenOpt(actorToken string) OAuthOption {
	return SetOAuthParam("actor_token", actorToken)
}

// ActorTokenTypeOpt rfc8693 'actor_token_type' param
//
// actor_token_type
//
//	An identifier, as described in Section 3, that indicates the type
//	of the security token in the "actor_token" parameter.  This is
//	REQUIRED when the "actor_token" parameter is present in the
//	request but MUST NOT be included otherwise.
func ActorTokenTypeOpt(actorTokenType string) OAuthOption {
	return SetOAuthParam("actor_token_type", actorTokenType)
}

// 5.5.1.  Individual Claims Requests
//
// JSON Object
//
//	Used to provide additional information about the Claim being
//	requested.  This specification defines the following members:
type OpenIdRequestedClaim struct {
	//    essential
	//       OPTIONAL.  Indicates whether the Claim being requested is an
	//       Essential Claim.  If the value is "true", this indicates that
	//       the Claim is an Essential Claim.
	// The default is "false".
	Essential bool `json:"essential,omitempty"`

	// value
	//    OPTIONAL.  Requests that the Claim be returned with a
	//    particular value.
	Value any `json:"value,omitempty"`

	// values
	//    OPTIONAL.  Requests that the Claim be returned with one of a
	//    set of values, with the values appearing in order of
	//    preference.  This is processed equivalently to a "value"
	//    request, except that a choice of acceptable Claim values is
	//    provided.
	Values []any `json:"values,omitempty"`
}

func NewOpenIdRequestedClaim(essential bool, values []any) *OpenIdRequestedClaim {
	c := &OpenIdRequestedClaim{
		Essential: essential,
	}

	if len(values) == 1 {
		c.Value = values[0]
		return c
	}

	c.Values = values
	return c
}

func (c *OpenIdRequestedClaim) GetValues() []any {
	if c.Value != "" {
		return []any{c.Value}
	}

	return c.Values
}

// 5.5.  Requesting Claims using the "claims" Request Parameter
type OpenIdRequestedClaimsParam struct {

	// userinfo
	//    OPTIONAL.  Requests that the listed individual Claims be returned
	//    from the UserInfo Endpoint.  If present, the listed Claims are
	//    being requested to be added to any Claims that are being requested
	//    using "scope" values.  If not present, the Claims being requested
	//    from the UserInfo Endpoint are only those requested using "scope"
	//    values.
	//    When the "userinfo" member is used, the request MUST also use a
	//    "response_type" value that results in an Access Token being issued
	//    to the Client for use at the UserInfo Endpoint.
	Userinfo map[string]*OpenIdRequestedClaim `json:"userinfo,omitempty"`

	// id_token
	//    OPTIONAL.  Requests that the listed individual Claims be returned
	//    in the ID Token.  If present, the listed Claims are being
	//    requested to be added to the default Claims in the ID Token.  If
	//    not present, the default ID Token Claims are requested, as per the
	//    ID Token definition in Section 2 and per the additional per-flow
	//    ID Token requirements in Sections 3.1.3.6, 3.2.2.10, 3.3.2.11, and
	//    3.3.3.6.
	IDToken map[string]*OpenIdRequestedClaim `json:"id_token,omitempty"`
}
