package tfa

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/thomseddon/traefik-forward-auth/internal/provider"
)

var config *Config

// Config holds the runtime application config.
type Config struct {
	LogLevel  string
	LogFormat string

	AuthHost               string
	CookieDomains          []CookieDomain
	InsecureCookie         bool
	CookieName             string
	CSRFCookieName         string
	DefaultAction          string
	DefaultProvider        string
	Domains                CommaSeparatedList
	LifetimeString         int
	LogoutRedirect         string
	MatchWhitelistOrDomain bool
	Path                   string
	SecretString           string `json:"-"`
	Whitelist              CommaSeparatedList
	Port                   int

	Providers provider.Providers

	// Filled during transformations
	Secret   []byte `json:"-"`
	Lifetime time.Duration
}

// NewGlobalConfig creates a new global config, parsed from command arguments and environment.
func NewGlobalConfig() *Config {
	var err error
	config, err = NewConfig(os.Args[1:])
	if err != nil {
		fmt.Printf("%+v\n", err)
		os.Exit(1)
	}

	return config
}

// NewConfig parses provided configuration into a Config object.
// Environment variables provide defaults; CLI flags override them.
func NewConfig(args []string) (*Config, error) {
	c := &Config{}

	fs := flag.NewFlagSet("traefik-forward-auth", flag.ContinueOnError)

	fs.StringVar(&c.LogLevel, "log-level", envString("LOG_LEVEL", "warn"), "Log level (trace, debug, info, warn, error, fatal, panic)")
	fs.StringVar(&c.LogFormat, "log-format", envString("LOG_FORMAT", "text"), "Log format (text, json, pretty)")

	fs.StringVar(&c.AuthHost, "auth-host", envString("AUTH_HOST", ""), "Single host to use when returning from 3rd party auth")
	cookieDomains := newCookieDomainSliceFlag(envCSV("COOKIE_DOMAIN"), &c.CookieDomains)
	fs.Var(cookieDomains, "cookie-domain", "Domain to set auth cookie on, can be set multiple times")
	insecureCookie, err := envBool("INSECURE_COOKIE", false)
	if err != nil {
		return c, err
	}
	fs.BoolVar(&c.InsecureCookie, "insecure-cookie", insecureCookie, "Use insecure cookies")
	fs.StringVar(&c.CookieName, "cookie-name", envString("COOKIE_NAME", "_forward_auth"), "Cookie Name")
	fs.StringVar(&c.CSRFCookieName, "csrf-cookie-name", envString("CSRF_COOKIE_NAME", "_forward_auth_csrf"), "CSRF Cookie Name")
	fs.StringVar(&c.DefaultAction, "default-action", envString("DEFAULT_ACTION", "auth"), "Default action (auth, allow)")
	fs.StringVar(&c.DefaultProvider, "default-provider", envString("DEFAULT_PROVIDER", "google"), "Default provider (google, oidc, generic-oauth)")

	domains := newCSVFlag(envCSV("DOMAIN"), &c.Domains)
	fs.Var(domains, "domain", "Only allow given email domains, can be set multiple times")
	lifetime, err := envInt("LIFETIME", 43200)
	if err != nil {
		return c, err
	}
	fs.IntVar(&c.LifetimeString, "lifetime", lifetime, "Lifetime in seconds")
	fs.StringVar(&c.LogoutRedirect, "logout-redirect", envString("LOGOUT_REDIRECT", ""), "URL to redirect to following logout")
	matchEither, err := envBool("MATCH_WHITELIST_OR_DOMAIN", false)
	if err != nil {
		return c, err
	}
	fs.BoolVar(&c.MatchWhitelistOrDomain, "match-whitelist-or-domain", matchEither, "Allow users that match *either* whitelist or domain")
	fs.StringVar(&c.Path, "url-path", envString("URL_PATH", "/_oauth"), "Callback URL Path")
	fs.StringVar(&c.SecretString, "secret", envString("SECRET", ""), "Secret used for signing (required)")
	whitelist := newCSVFlag(envCSV("WHITELIST"), &c.Whitelist)
	fs.Var(whitelist, "whitelist", "Only allow given email addresses, can be set multiple times")
	port, err := envInt("PORT", 4181)
	if err != nil {
		return c, err
	}
	fs.IntVar(&c.Port, "port", port, "Port to listen on")

	// Google provider
	fs.StringVar(&c.Providers.Google.ClientID, "providers.google.client-id", envString("PROVIDERS_GOOGLE_CLIENT_ID", ""), "Google Client ID")
	fs.StringVar(&c.Providers.Google.ClientSecret, "providers.google.client-secret", envString("PROVIDERS_GOOGLE_CLIENT_SECRET", ""), "Google Client Secret")
	fs.StringVar(&c.Providers.Google.Prompt, "providers.google.prompt", envString("PROVIDERS_GOOGLE_PROMPT", "select_account"), "Space separated list of OpenID prompt options")

	// OIDC provider
	fs.StringVar(&c.Providers.OIDC.IssuerURL, "providers.oidc.issuer-url", envString("PROVIDERS_OIDC_ISSUER_URL", ""), "OIDC Issuer URL")
	fs.StringVar(&c.Providers.OIDC.ClientID, "providers.oidc.client-id", envString("PROVIDERS_OIDC_CLIENT_ID", ""), "OIDC Client ID")
	fs.StringVar(&c.Providers.OIDC.ClientSecret, "providers.oidc.client-secret", envString("PROVIDERS_OIDC_CLIENT_SECRET", ""), "OIDC Client Secret")
	fs.StringVar(&c.Providers.OIDC.Resource, "providers.oidc.resource", envString("PROVIDERS_OIDC_RESOURCE", ""), "Optional resource indicator")

	// Generic OAuth provider
	fs.StringVar(&c.Providers.GenericOAuth.AuthURL, "providers.generic-oauth.auth-url", envString("PROVIDERS_GENERIC_OAUTH_AUTH_URL", ""), "Auth/Login URL")
	fs.StringVar(&c.Providers.GenericOAuth.TokenURL, "providers.generic-oauth.token-url", envString("PROVIDERS_GENERIC_OAUTH_TOKEN_URL", ""), "Token URL")
	fs.StringVar(&c.Providers.GenericOAuth.UserURL, "providers.generic-oauth.user-url", envString("PROVIDERS_GENERIC_OAUTH_USER_URL", ""), "URL used to retrieve user info")
	fs.StringVar(&c.Providers.GenericOAuth.ClientID, "providers.generic-oauth.client-id", envString("PROVIDERS_GENERIC_OAUTH_CLIENT_ID", ""), "Generic OAuth Client ID")
	fs.StringVar(&c.Providers.GenericOAuth.ClientSecret, "providers.generic-oauth.client-secret", envString("PROVIDERS_GENERIC_OAUTH_CLIENT_SECRET", ""), "Generic OAuth Client Secret")
	fs.StringVar(&c.Providers.GenericOAuth.Resource, "providers.generic-oauth.resource", envString("PROVIDERS_GENERIC_OAUTH_RESOURCE", ""), "Optional resource indicator")
	fs.StringVar(&c.Providers.GenericOAuth.TokenStyle, "providers.generic-oauth.token-style", envString("PROVIDERS_GENERIC_OAUTH_TOKEN_STYLE", "header"), "How token is presented when querying the User URL (header, query)")

	defaultScopes := envCSV("PROVIDERS_GENERIC_OAUTH_SCOPE")
	if len(defaultScopes) == 0 {
		defaultScopes = []string{"profile", "email"}
	}
	scopesList := CommaSeparatedList{}
	scopesFlag := newCSVFlag(defaultScopes, &scopesList)
	fs.Var(scopesFlag, "providers.generic-oauth.scope", "Scopes")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		return c, err
	}

	c.Providers.GenericOAuth.Scopes = []string(scopesList)

	// Validate choice flags
	if err := validateChoice("log-level", c.LogLevel, []string{"trace", "debug", "info", "warn", "error", "fatal", "panic"}); err != nil {
		return c, err
	}
	if err := validateChoice("log-format", c.LogFormat, []string{"text", "json", "pretty"}); err != nil {
		return c, err
	}
	if err := validateChoice("default-action", c.DefaultAction, []string{"auth", "allow"}); err != nil {
		return c, err
	}
	if err := validateChoice("default-provider", c.DefaultProvider, []string{"google", "oidc", "generic-oauth"}); err != nil {
		return c, err
	}
	if err := validateChoice("providers.generic-oauth.token-style", c.Providers.GenericOAuth.TokenStyle, []string{"header", "query"}); err != nil {
		return c, err
	}

	// Transformations
	if len(c.Path) > 0 && c.Path[0] != '/' {
		c.Path = "/" + c.Path
	}
	c.Secret = []byte(c.SecretString)
	c.Lifetime = time.Second * time.Duration(c.LifetimeString)

	return c, nil
}

// Validate validates a config object.
func (c *Config) Validate() {
	if len(c.Secret) == 0 {
		logFatal("\"secret\" option must be set")
	} else if len(c.Secret) < 32 {
		log.Warn("Weak secret configured; recommend at least 32 bytes", "length", len(c.Secret))
	}

	if c.LogoutRedirect != "" {
		u, err := url.Parse(c.LogoutRedirect)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			logFatal("invalid logout-redirect URL: must be an absolute http or https URL", "url", c.LogoutRedirect)
		}
	}

	if c.DefaultProvider == "generic-oauth" && c.Providers.GenericOAuth.TokenStyle == "query" {
		log.Warn("providers.generic-oauth.token-style=query exposes access tokens in URL query strings; prefer \"header\"")
	}

	if err := c.setupProvider(c.DefaultProvider); err != nil {
		logFatal(err.Error())
	}
}

func (c Config) String() string {
	jsonConf, _ := json.Marshal(c)
	return string(jsonConf)
}

// GetProvider returns the provider of the given name.
func (c *Config) GetProvider(name string) (provider.Provider, error) {
	switch name {
	case "google":
		return &c.Providers.Google, nil
	case "oidc":
		return &c.Providers.OIDC, nil
	case "generic-oauth":
		return &c.Providers.GenericOAuth, nil
	}

	return nil, fmt.Errorf("Unknown provider: %s", name)
}

// GetConfiguredProvider returns the provider of the given name if it is configured.
func (c *Config) GetConfiguredProvider(name string) (provider.Provider, error) {
	if name != c.DefaultProvider {
		return nil, fmt.Errorf("Unconfigured provider: %s", name)
	}

	return c.GetProvider(name)
}

func (c *Config) setupProvider(name string) error {
	p, err := c.GetProvider(name)
	if err != nil {
		return err
	}

	return p.Setup()
}

func validateChoice(name, value string, allowed []string) error {
	if !slices.Contains(allowed, value) {
		return fmt.Errorf("invalid value %q for %s, must be one of: %s", value, name, strings.Join(allowed, ", "))
	}
	return nil
}

func envString(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) (bool, error) {
	v, ok := os.LookupEnv(key)
	if !ok || v == "" {
		return fallback, nil
	}
	return strconv.ParseBool(v)
}

func envInt(key string, fallback int) (int, error) {
	v, ok := os.LookupEnv(key)
	if !ok || v == "" {
		return fallback, nil
	}
	return strconv.Atoi(v)
}

func envCSV(key string) []string {
	v, ok := os.LookupEnv(key)
	if !ok || v == "" {
		return nil
	}
	return strings.Split(v, ",")
}

// CommaSeparatedList represents a comma-separated string slice flag.
type CommaSeparatedList []string

type csvFlag struct {
	target *CommaSeparatedList
	isSet  bool
}

func newCSVFlag(defaults []string, target *CommaSeparatedList) *csvFlag {
	if len(defaults) > 0 {
		*target = append(*target, defaults...)
	}
	return &csvFlag{target: target}
}

func (f *csvFlag) String() string {
	if f.target == nil {
		return ""
	}
	return strings.Join(*f.target, ",")
}

func (f *csvFlag) Set(value string) error {
	if !f.isSet {
		*f.target = nil
		f.isSet = true
	}
	if value == "" {
		return nil
	}
	*f.target = append(*f.target, strings.Split(value, ",")...)
	return nil
}

type cookieDomainSliceFlag struct {
	target *[]CookieDomain
	isSet  bool
}

func newCookieDomainSliceFlag(defaults []string, target *[]CookieDomain) *cookieDomainSliceFlag {
	for _, d := range defaults {
		if d != "" {
			*target = append(*target, *NewCookieDomain(d))
		}
	}
	return &cookieDomainSliceFlag{target: target}
}

func (f *cookieDomainSliceFlag) String() string {
	if f.target == nil {
		return ""
	}
	var out []string
	for _, d := range *f.target {
		out = append(out, d.Domain)
	}
	return strings.Join(out, ",")
}

func (f *cookieDomainSliceFlag) Set(value string) error {
	if !f.isSet {
		*f.target = nil
		f.isSet = true
	}
	if value == "" {
		return nil
	}
	for _, d := range strings.Split(value, ",") {
		*f.target = append(*f.target, *NewCookieDomain(d))
	}
	return nil
}
