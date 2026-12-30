package tfa

import (
	"fmt"
	"html"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/thomseddon/traefik-forward-auth/internal/provider"
)

// Server handles forward-auth HTTP requests.
type Server struct {
	defaultHandler http.HandlerFunc
}

// NewServer creates a new server object and configures the default handler.
func NewServer() *Server {
	s := &Server{}
	if config.DefaultAction == "allow" {
		s.defaultHandler = s.AllowHandler()
	} else {
		s.defaultHandler = s.AuthHandler(config.DefaultProvider)
	}
	return s
}

// RootHandler overwrites the request method, host, and URL with those from the
// forwarded request headers and dispatches to callback, logout, or default handler.
func (s *Server) RootHandler(w http.ResponseWriter, r *http.Request) {
	if method := r.Header.Get("X-Forwarded-Method"); method != "" {
		r.Method = method
	}
	if host := r.Header.Get("X-Forwarded-Host"); host != "" {
		r.Host = host
	}

	if _, ok := r.Header["X-Forwarded-Uri"]; ok {
		parsed, err := url.Parse(r.Header.Get("X-Forwarded-Uri"))
		if err != nil {
			log.Warn("Invalid X-Forwarded-Uri header", "error", err)
			http.Error(w, "Bad request", http.StatusBadRequest)
			return
		}
		r.URL = parsed
	}

	if r.URL.Path == config.Path {
		s.AuthCallbackHandler().ServeHTTP(w, r)
		return
	}
	if r.URL.Path == config.Path+"/logout" {
		s.LogoutHandler().ServeHTTP(w, r)
		return
	}

	s.defaultHandler.ServeHTTP(w, r)
}

// AllowHandler allows requests unconditionally.
func (s *Server) AllowHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.logger(r, "Allow", "Allowing request")
		w.WriteHeader(http.StatusOK)
	}
}

// AuthHandler authenticates requests using the configured provider.
func (s *Server) AuthHandler(providerName string) http.HandlerFunc {
	p, _ := config.GetConfiguredProvider(providerName)

	return func(w http.ResponseWriter, r *http.Request) {
		logger := s.logger(r, "Auth", "Authenticating request")

		c, err := r.Cookie(config.CookieName)
		if err != nil {
			s.authRedirect(logger, w, r, p)
			return
		}

		email, err := ValidateCookie(r, c)
		if err != nil {
			if err.Error() == "Cookie has expired" {
				logger.Info("Cookie has expired")
				s.authRedirect(logger, w, r, p)
			} else {
				logger.Warn("Invalid cookie", "error", err)
				unauthorized(w, r)
			}
			return
		}

		if !ValidateEmail(email) {
			logger.Warn("Invalid email", "email", sanitizeLog(email))
			unauthorized(w, r)
			return
		}

		logger.Debug("Allowing valid request")
		w.Header().Set("X-Forwarded-User", email)
		w.WriteHeader(http.StatusOK)
	}
}

// AuthCallbackHandler handles OAuth/OIDC callback requests.
func (s *Server) AuthCallbackHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := s.logger(r, "AuthCallback", "Handling callback")

		state := r.URL.Query().Get("state")
		if err := ValidateState(state); err != nil {
			logger.Warn("Error validating state", "error", err)
			http.Error(w, "Not authorized", http.StatusUnauthorized)
			return
		}

		c, err := FindCSRFCookie(r, state)
		if err != nil {
			logger.Info("Missing csrf cookie")
			http.Error(w, "Not authorized", http.StatusUnauthorized)
			return
		}

		valid, providerName, redirect, err := ValidateCSRFCookie(c, state)
		if !valid {
			logger.Warn("Error validating csrf cookie", "error", err)
			http.Error(w, "Not authorized", http.StatusUnauthorized)
			return
		}

		if !isAllowedRedirect(r, redirect) {
			logger.Warn("Invalid redirect URL in csrf state", "redirect", sanitizeLog(redirect))
			http.Error(w, "Not authorized", http.StatusUnauthorized)
			return
		}

		p, err := config.GetConfiguredProvider(providerName)
		if err != nil {
			logger.Warn("Invalid provider in csrf cookie", "error", err, "provider", sanitizeLog(providerName))
			http.Error(w, "Not authorized", http.StatusUnauthorized)
			return
		}

		http.SetCookie(w, ClearCSRFCookie(r, c))

		token, err := p.ExchangeCode(redirectUri(r), r.URL.Query().Get("code"))
		if err != nil {
			logger.Error("Code exchange failed with provider", "error", err)
			http.Error(w, "Service unavailable", http.StatusServiceUnavailable)
			return
		}

		user, err := p.GetUser(token)
		if err != nil {
			logger.Error("Error getting user", "error", err)
			http.Error(w, "Service unavailable", http.StatusServiceUnavailable)
			return
		}

		http.SetCookie(w, MakeCookie(r, user.Email))
		logger.Info("Successfully generated auth cookie, redirecting user.",
			"provider", sanitizeLog(providerName),
			"redirect", sanitizeLog(redirect),
			"user", sanitizeLog(user.Email),
		)

		http.Redirect(w, r, redirect, http.StatusTemporaryRedirect)
	}
}

// LogoutHandler logs a user out.
func (s *Server) LogoutHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, ClearCookie(r))

		logger := s.logger(r, "Logout", "Handling logout")
		logger.Info("Logged out user")

		if config.LogoutRedirect != "" {
			http.Redirect(w, r, config.LogoutRedirect, http.StatusTemporaryRedirect)
		} else {
			http.Error(w, "You have been logged out", http.StatusUnauthorized)
		}
	}
}

func (s *Server) authRedirect(logger *slog.Logger, w http.ResponseWriter, r *http.Request, p provider.Provider) {
	err, nonce := Nonce()
	if err != nil {
		logger.Error("Error generating nonce", "error", err)
		http.Error(w, "Service unavailable", http.StatusServiceUnavailable)
		return
	}

	csrf := MakeCSRFCookie(r, nonce)
	http.SetCookie(w, csrf)

	if !config.InsecureCookie && r.Header.Get("X-Forwarded-Proto") != "https" {
		logger.Warn("You are using \"secure\" cookies for a request that was not " +
			"received via https. You should either redirect to https or pass the " +
			"\"insecure-cookie\" config option to permit cookies via http.")
	}

	loginURL := p.GetLoginURL(redirectUri(r), MakeState(r, p, nonce))
	http.Redirect(w, r, loginURL, http.StatusTemporaryRedirect)

	logger.Debug("Set CSRF cookie and redirected to provider login url", "login_url", loginURL)
}

func (s *Server) logger(r *http.Request, handler, msg string) *slog.Logger {
	logger := log.With(
		"handler", handler,
		"method", sanitizeLog(r.Header.Get("X-Forwarded-Method")),
		"proto", sanitizeLog(r.Header.Get("X-Forwarded-Proto")),
		"host", sanitizeLog(r.Header.Get("X-Forwarded-Host")),
		"uri", sanitizeLog(r.Header.Get("X-Forwarded-Uri")),
		"source_ip", sanitizeLog(r.Header.Get("X-Forwarded-For")),
	)

	logger.Debug(msg)
	return logger
}

func sanitizeLog(s string) string {
	s = strings.ReplaceAll(s, "\n", "")
	s = strings.ReplaceAll(s, "\r", "")
	return s
}

func isAllowedRedirect(r *http.Request, redirect string) bool {
	u, err := url.Parse(redirect)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return false
	}

	reqHost := strings.Split(r.Host, ":")[0]
	targetHost := strings.Split(u.Host, ":")[0]
	if targetHost == reqHost {
		return true
	}

	if matched, _ := matchCookieDomains(targetHost); matched {
		return true
	}

	return false
}

func unauthorized(w http.ResponseWriter, r *http.Request) {
	if strings.Contains(r.Header.Get("Accept"), "text/html") {
		logoutURL := html.EscapeString(config.Path + "/logout")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprintf(w, "<!doctype html><html><head><meta charset=\"utf-8\"><title>Not authorized</title></head><body><p>Not authorized.</p><p><a href=\"%s\">Log out</a></p></body></html>\n", logoutURL)
		return
	}

	http.Error(w, "Not authorized", http.StatusUnauthorized)
}
