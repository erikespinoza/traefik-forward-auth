package tfa

import (
	"bytes"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConfigDefaults(t *testing.T) {
	assert := assert.New(t)
	c, err := NewConfig([]string{})
	require.Nil(t, err)

	assert.Equal("warn", c.LogLevel)
	assert.Equal("text", c.LogFormat)

	assert.Equal("", c.AuthHost)
	assert.Len(c.CookieDomains, 0)
	assert.False(c.InsecureCookie)
	assert.Equal("_forward_auth", c.CookieName)
	assert.Equal("_forward_auth_csrf", c.CSRFCookieName)
	assert.Equal("auth", c.DefaultAction)
	assert.Equal("google", c.DefaultProvider)
	assert.Len(c.Domains, 0)
	assert.Equal(time.Second*time.Duration(43200), c.Lifetime)
	assert.Equal("", c.LogoutRedirect)
	assert.False(c.MatchWhitelistOrDomain)
	assert.Equal("/_oauth", c.Path)
	assert.Len(c.Whitelist, 0)
	assert.Equal(4181, c.Port)

	assert.Equal("select_account", c.Providers.Google.Prompt)
	assert.Equal([]string{"profile", "email"}, c.Providers.GenericOAuth.Scopes)
	assert.Equal("header", c.Providers.GenericOAuth.TokenStyle)
}

func TestConfigParseArgs(t *testing.T) {
	assert := assert.New(t)
	c, err := NewConfig([]string{
		"--cookie-name=cookiename",
		"--csrf-cookie-name", "csrfcookiename",
		"--default-provider", "oidc",
		"--cookie-domain=one.com,two.org",
		"--cookie-domain=three.net",
		"--domain=example.com,example.org",
		"--whitelist=alice@example.com",
		"--port=8000",
	})
	require.Nil(t, err)

	assert.Equal("cookiename", c.CookieName)
	assert.Equal("csrfcookiename", c.CSRFCookieName)
	assert.Equal("oidc", c.DefaultProvider)
	assert.Equal(8000, c.Port)
	assert.Equal([]CookieDomain{
		*NewCookieDomain("one.com"),
		*NewCookieDomain("two.org"),
		*NewCookieDomain("three.net"),
	}, c.CookieDomains)
	assert.Equal(CommaSeparatedList{"example.com", "example.org"}, c.Domains)
	assert.Equal(CommaSeparatedList{"alice@example.com"}, c.Whitelist)
}

func TestConfigParseUnknownFlags(t *testing.T) {
	_, err := NewConfig([]string{
		"--unknown=_oauthpath2",
	})
	assert.Error(t, err)
}

func TestConfigParseInvalidChoice(t *testing.T) {
	_, err := NewConfig([]string{"--default-provider=bad"})
	assert.Error(t, err)

	_, err = NewConfig([]string{"--default-action=bad"})
	assert.Error(t, err)

	_, err = NewConfig([]string{"--log-level=bad"})
	assert.Error(t, err)
}

func TestConfigParseEnvironment(t *testing.T) {
	assert := assert.New(t)
	t.Setenv("COOKIE_NAME", "env_cookie_name")
	t.Setenv("PROVIDERS_GOOGLE_CLIENT_ID", "env_client_id")
	t.Setenv("COOKIE_DOMAIN", "test1.com,example.org")
	t.Setenv("DOMAIN", "test2.com,example.org")
	t.Setenv("WHITELIST", "test3.com,example.org")
	t.Setenv("INSECURE_COOKIE", "true")
	t.Setenv("LIFETIME", "3600")
	t.Setenv("PROVIDERS_GENERIC_OAUTH_SCOPE", "openid,email")

	c, err := NewConfig([]string{})
	require.Nil(t, err)

	assert.Equal("env_cookie_name", c.CookieName)
	assert.Equal("env_client_id", c.Providers.Google.ClientID)
	assert.Equal([]CookieDomain{
		*NewCookieDomain("test1.com"),
		*NewCookieDomain("example.org"),
	}, c.CookieDomains)
	assert.Equal(CommaSeparatedList{"test2.com", "example.org"}, c.Domains)
	assert.Equal(CommaSeparatedList{"test3.com", "example.org"}, c.Whitelist)
	assert.True(c.InsecureCookie)
	assert.Equal(time.Second*3600, c.Lifetime)
	assert.Equal([]string{"openid", "email"}, c.Providers.GenericOAuth.Scopes)
}

func TestConfigFlagOverridesEnv(t *testing.T) {
	t.Setenv("COOKIE_NAME", "env_cookie_name")
	t.Setenv("DOMAIN", "env.com")

	c, err := NewConfig([]string{
		"--cookie-name=flag_cookie_name",
		"--domain=flag.com",
	})
	require.Nil(t, err)

	assert.Equal(t, "flag_cookie_name", c.CookieName)
	assert.Equal(t, CommaSeparatedList{"flag.com"}, c.Domains)
}

func TestConfigTransformation(t *testing.T) {
	assert := assert.New(t)
	c, err := NewConfig([]string{
		"--url-path=_oauthpath",
		"--secret=verysecret",
		"--lifetime=200",
	})
	require.Nil(t, err)

	assert.Equal("/_oauthpath", c.Path, "path should add slash to front")
	assert.Equal("verysecret", c.SecretString)
	assert.Equal([]byte("verysecret"), c.Secret, "secret should be converted to byte array")
	assert.Equal(200, c.LifetimeString)
	assert.Equal(time.Second*time.Duration(200), c.Lifetime, "lifetime should be read and converted to duration")
}

func TestConfigValidate(t *testing.T) {
	assert := assert.New(t)

	var buf bytes.Buffer
	origLog := log
	origExit := exitFunc
	defer func() {
		log = origLog
		exitFunc = origExit
	}()

	var exitCodes []int
	log = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelError}))
	exitFunc = func(code int) {
		exitCodes = append(exitCodes, code)
	}

	c, err := NewConfig([]string{})
	require.Nil(t, err)
	c.Validate()

	assert.Contains(buf.String(), `\"secret\" option must be set`)
	assert.Contains(buf.String(), "providers.google.client-id, providers.google.client-secret must be set")
	assert.Equal([]int{1, 1}, exitCodes)
}

func TestConfigGetProvider(t *testing.T) {
	assert := assert.New(t)
	c, _ := NewConfig([]string{})

	p, err := c.GetProvider("google")
	assert.Nil(err)
	assert.Equal(&c.Providers.Google, p)

	p, err = c.GetProvider("oidc")
	assert.Nil(err)
	assert.Equal(&c.Providers.OIDC, p)

	p, err = c.GetProvider("generic-oauth")
	assert.Nil(err)
	assert.Equal(&c.Providers.GenericOAuth, p)

	_, err = c.GetProvider("bad")
	if assert.Error(err) {
		assert.Equal("Unknown provider: bad", err.Error())
	}
}

func TestConfigGetConfiguredProvider(t *testing.T) {
	assert := assert.New(t)
	c, _ := NewConfig([]string{})

	p, err := c.GetConfiguredProvider("google")
	assert.Nil(err)
	assert.Equal(&c.Providers.Google, p)

	_, err = c.GetConfiguredProvider("oidc")
	if assert.Error(err) {
		assert.Equal("Unconfigured provider: oidc", err.Error())
	}
}
