package oauthx

import (
	"context"
	"fmt"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

// for mocking
var TimeFunc = time.Now

// RefreshFunc function for refreshing TokenCache entry.
//
// WARNING *TokenResponse can be nil
type RefreshFunc func(context.Context, *TokenResponse) (token *TokenResponse, ttl time.Duration, err error)

// RefreshEcho
func RefreshEcho(_ context.Context, t *TokenResponse) (token *TokenResponse, ttl time.Duration, err error) {
	return t, t.GetTTL(), nil
}

// RefreshClientCredentialFunc return a TokenCache refresh function using
// client credential grant with selected scopes
func RefreshClientCredentialFunc(c *OAuthClient, scopes ...string) RefreshFunc {
	req := NewClientCredentialsGrantTokenRequest(scopes...)
	return func(ctx context.Context, tr *TokenResponse) (token *TokenResponse, ttl time.Duration, err error) {

		at, err := c.DoTokenRequest(ctx, req)
		if err != nil {
			return nil, -1 * time.Hour, err

		}

		ttl = at.GetTTL()

		return at, ttl, nil
	}
}

type TokenCacheOptionFunc func(a *TokenCache) error

func WithTTL(ttl time.Duration) TokenCacheOptionFunc {
	return func(a *TokenCache) error {
		a.ttl = ttl
		return nil
	}
}

func WithInitialValue(val *TokenResponse) TokenCacheOptionFunc {
	return func(a *TokenCache) error {
		a.entry = val
		return nil
	}
}

func WithRefreshFunc(fn RefreshFunc) TokenCacheOptionFunc {
	return func(a *TokenCache) error {
		a.refreshCache = fn
		return nil
	}
}

type TokenCache struct {
	expiry time.Time
	entry  *TokenResponse
	ttl    time.Duration

	mutex sync.RWMutex

	requestGroup singleflight.Group

	refreshCache RefreshFunc // closure to refresh cache
}

func NewAccessTokenCache(opts ...TokenCacheOptionFunc) (*TokenCache, error) {

	a := &TokenCache{
		entry:        nil,
		ttl:          15 * time.Minute,
		expiry:       TimeFunc().Add(-1 * time.Hour), // start expired
		refreshCache: RefreshEcho,                    // dummy echo refresh
	}

	for _, fn := range opts {
		err := fn(a)
		if err != nil {
			return nil, err
		}
	}

	return a, nil

}

// Expired return if the access token is expired
// rounded at Seconds precision
func (c *TokenCache) Expired() bool {
	c.mutex.RLock()
	defer c.mutex.RUnlock()

	return c.expiry.Round(time.Second).Before(TimeFunc())
}

func (c *TokenCache) GetEntry() *TokenResponse {
	c.mutex.RLock()
	defer c.mutex.RUnlock()

	return c.entry
}

func (c *TokenCache) UpdateEntry(t *TokenResponse, ttl time.Duration) {
	c.mutex.Lock()
	defer c.mutex.Unlock()

	exp := TimeFunc().Add(ttl)

	c.entry = t
	c.ttl = ttl
	c.expiry = exp
}

// Refresh force a refresh of the cache
func (c *TokenCache) Refresh(ctx context.Context) error {

	entry := c.GetEntry()
	return c.refreshEntry(ctx, entry)
}

func (c *TokenCache) refreshEntry(ctx context.Context, e *TokenResponse) error {

	key := ""
	if e != nil {
		key = e.AccessToken
	}

	_, err, _ := c.requestGroup.Do(key, func() (any, error) {

		token, ttl, err := c.refreshCache(ctx, e)
		if err == nil {
			c.UpdateEntry(token, ttl)
			return token, nil
		}
		return "", err
	})
	if err != nil {
		return fmt.Errorf("cache: error refreshing  - %w", err)
	}

	return nil
}

// GetValueOrRefresh if cache entry not expired, return entry, otherwise
// refresh cache entry and return entry
func (c *TokenCache) GetValueOrRefresh(ctx context.Context) (*TokenResponse, error) {

	// read entry
	entry := c.GetEntry()

	if !c.Expired() {
		return entry, nil
	}

	// refresh and update new entry
	err := c.refreshEntry(ctx, entry)
	if err != nil {
		return nil, fmt.Errorf("cache: refresh %w", err)
	}

	// read entry again
	entry = c.GetEntry()
	return entry, nil

}
