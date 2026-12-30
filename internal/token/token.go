package token

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const AssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

type Claims struct {
	Issuer   string `json:"iss"`
	Audience string `json:"aud"`
	Subject  string `json:"sub"`
	Tenant   string `json:"tenant,omitempty"`
	ID       string `json:"jti"`
	Issued   int64  `json:"iat"`
	Expires  int64  `json:"exp"`
	Kind     string `json:"kind,omitempty"`
	Scope    string `json:"scope,omitempty"`
	Client   string `json:"client_id,omitempty"`
	Grant    string `json:"grant,omitempty"`
	AuthTime int64  `json:"auth_time,omitempty"`
}

func Public(k jose.JSONWebKey) bool {
	p, ok := k.Key.(*ecdsa.PublicKey)
	return ok && k.Valid() && p.Curve == elliptic.P256()
}

func Sign(k jose.JSONWebKey, c Claims) (string, error) {
	typ := jose.ContentType("at+jwt")
	ttl := int64(600)
	if c.Kind == "" {
		typ = "client-authentication+jwt"
		ttl = 30
	}
	c.Issued = time.Now().Unix()
	c.Expires = c.Issued + ttl
	c.ID = rand.Text()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: k}, new(jose.SignerOptions).WithType(typ))
	if err != nil {
		return "", err
	}
	return jwt.Signed(signer).Claims(c).Serialize()
}

func Parse(raw string) (*jwt.JSONWebToken, error) {
	return jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES256})
}

func Verify(raw string, keys jose.JSONWebKeySet, issuer, audience string) (Claims, error) {
	var c Claims
	t, err := Parse(raw)
	if err != nil {
		return c, err
	}
	if err = t.Claims(keys, &c); err != nil {
		return c, err
	}
	now := time.Now().Unix()
	if t.Headers[0].ExtraHeaders["typ"] != "at+jwt" || c.Issuer != issuer || c.Audience != audience || c.Expires <= now {
		return c, errors.New("invalid access token")
	}
	return c, nil
}
