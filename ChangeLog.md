# ChangeLog

## Unreleased

### Breaking Changes
- Removed `--rule.*` selective routing rules and `--default-rule-syntax`. Configure selective authentication using per-router Traefik `forwardAuth` middleware instead.
- Removed `--config` / `$CONFIG` INI and legacy space-separated config file parsing. Configuration is now supplied via CLI flags and environment variables.
- Removed deprecated legacy flags/env vars: `cookie-domains`/`COOKIE_DOMAINS`, `cookie-secret`/`COOKIE_SECRET`, `cookie-secure`/`COOKIE_SECURE`, `client-id`/`CLIENT_ID`, `client-secret`/`CLIENT_SECRET`, and `prompt`/`PROMPT`.

### Changed (Blast Radius Reduction)
- Removed `github.com/traefik/traefik/v3` and its 5 Containous `replace` directives (eliminating transitive Kubernetes, OpenTelemetry, DNS, and OpenAPI dependencies).
- Replaced `github.com/thomseddon/go-flags` with Go stdlib `flag` and environment variable helpers.
- Replaced `github.com/sirupsen/logrus` with Go stdlib `log/slog`.
- Consolidated `Dockerfile`, `Dockerfile.arm`, and `Dockerfile.arm64` into a single multi-arch `Dockerfile` using `TARGETOS`/`TARGETARCH`, `-trimpath -ldflags="-s -w"`, and non-root `USER 65532:65532`.
- Removed obsolete `test/config0`, `test/config1`, and `test/config-legacy` fixtures and rule/INI references in `examples/` and `README.md`.

### Security & Reliability Fixes
- Fixed `ValidateDomains` to require exactly one `@` sign (`len(parts) == 2`).
- Set `SameSite=Lax` on auth and CSRF cookies.
- Handled `url.Parse` errors on `X-Forwarded-Uri` (returns `400 Bad Request` instead of panicking).
- Stopped logging raw cookies and `csrf_cookie` values in server logs.
- Added constant-time comparison and explicit state length check in `ValidateCSRFCookie`.
- Added 10s HTTP client timeouts for outbound provider requests and non-2xx status checks in `google` and `generic-oauth` providers.
- Upgraded `github.com/coreos/go-oidc` from `v2.5.0+incompatible` to `github.com/coreos/go-oidc/v3 v3.22.0` (removing `gopkg.in/go-jose/go-jose.v2`).
- Added null-byte (`\x00`) delimiters between `cookieDomain`, `email`, and `expires` in `cookieSignature` HMAC (note: invalidates existing session cookies on deploy).
- Added warning when `SECRET` is shorter than 32 bytes.
- Added absolute `http`/`https` validation for `LOGOUT_REDIRECT`.
- Added warning when `providers.generic-oauth.token-style=query` is configured.
- Added explicit `http.Server` timeouts (`ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, `IdleTimeout`) and dedicated `http.ServeMux` in `cmd/main.go`.
- Preserved original `r.Method`/`r.Host` when `X-Forwarded-Method`/`X-Forwarded-Host` headers are absent or empty.
- Logged server bind/listen failures at `ERROR` level and exited with code `1` in `cmd/main.go`.
- Bounded provider JSON response decoding with `io.LimitReader` (1 MB) in `google` and `generic-oauth`.
- Removed dead `go-flags` struct tags from provider structs and replaced deprecated `io/ioutil` in provider tests.
- Updated GitHub Actions workflows (`ci.yml`, `codeql-analysis.yml`, `release.yml`) to `actions/checkout@v7`, `actions/setup-go@v7`, `github/codeql-action/*@v4`, and built-in `gh release upload` (removing `dep ensure`, `octokit/request-action`, and `actions/upload-release-asset@v1`).
- Rendered a minimal HTML `401 Not authorized` page with a `<config.Path>/logout` link for browser requests (`Accept: text/html`) on invalid cookie or rejected email; non-HTML clients continue receiving plain text `401`.
- Validated OAuth callback redirect targets (`isAllowedRedirect`: `http`/`https`, matching request host or configured `COOKIE_DOMAIN`) before code exchange and redirect to resolve CodeQL `go/unvalidated-url-redirection`.
- Stripped `\n`/`\r` from request-derived log fields (`sanitizeLog`) to resolve CodeQL `go/log-injection`.
