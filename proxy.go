package main

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/go-kit/log"
	"github.com/go-kit/log/level"
	"github.com/golang-jwt/jwt/v5"
	"github.com/grafana/loki/pkg/logql/syntax"
	"github.com/lestrrat-go/jwx/jwk"
	"github.com/prometheus/prometheus/model/labels"
)

type Enforcer struct {
	ctx          context.Context
	logger       log.Logger
	lokiUser     *string
	lokiPass     *string
	authUser     *string
	authPassSha  *string
	jwksEndpoint *string
	ar           *jwk.AutoRefresh // Auto-refreshing JWKs endpoint wrapper
	target       *url.URL
	config       *Config
	proxyPass    *httputil.ReverseProxy // Reverse proxy for requests without LogQL rewriting
	proxyQuery   *httputil.ReverseProxy // Reverse proxy for requests with LogQL rewriting
	proxySeries  *httputil.ReverseProxy // Reverse proxy for requests with LogQL rewriting
}

func newEnforcer(ctx context.Context, addr *string, lokiUser *string, lokiPass *string, authUser *string, authPassSha *string, jwksEndpoint *string, ar *jwk.AutoRefresh, cfg *Config, logger log.Logger) *Enforcer {
	target, err := url.Parse(*addr)
	if err != nil {
		level.Error(logger).Log("msg", "Unable to parse addr as url", "error", err)
		os.Exit(1)
	}
	level.Info(logger).Log("msg", fmt.Sprintf("Listening on :8080, forwarding to Loki upstream: %s://%s", target.Scheme, target.Host))

	e := &Enforcer{
		ctx:          ctx,
		target:       target,
		lokiUser:     lokiUser,
		lokiPass:     lokiPass,
		authUser:     authUser,
		authPassSha:  authPassSha,
		jwksEndpoint: jwksEndpoint,
		ar:           ar,
		logger:       logger,
		config:       cfg,
	}
	e.proxyPass = e.proxyFactory("")
	e.proxyQuery = e.proxyFactory("query")
	e.proxySeries = e.proxyFactory("match[]")
	return e
}

func (e *Enforcer) NotFound(w http.ResponseWriter, r *http.Request) {
	level.Debug(e.logger).Log("msg", "NotFound", "request", dumpReq(r, false))

	_, ok := e.OAuth(w, r)
	if ok {
		w.WriteHeader(http.StatusNotFound)
	}
}

func (e *Enforcer) Health(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
}

func (e *Enforcer) Pass(w http.ResponseWriter, r *http.Request) {
	level.Debug(e.logger).Log("msg", "Pass", "request", dumpReq(r, false))

	claims, ok := e.OAuth(w, r)
	if ok {
		// Add Custom Headers for JWT Authenticated User
		// X-User-Email
		// X-User-Groups (comma separated)
		r.Header.Set("X-User-Email", fmt.Sprintf("%v", claims["email"]))
		var groups []string // Typecast []any to []string for claims["groups"]
		for _, group := range claims["groups"].([]any) {
			groups = append(groups, fmt.Sprintf("%v", group))
		}
		r.Header.Set("X-User-Groups", strings.Join(groups, ","))

		e.proxyPass.ServeHTTP(w, r)
	}
}

func (e *Enforcer) Query(w http.ResponseWriter, r *http.Request) {
	level.Debug(e.logger).Log("msg", "Query", "request", dumpReq(r, false))

	claims, ok := e.OAuth(w, r)
	if ok {
		// Add Custom Headers for JWT Authenticated User
		// X-User-Email
		// X-User-Groups (comma separated)
		r.Header.Set("X-User-Email", fmt.Sprintf("%v", claims["email"]))
		var groups []string // Typecast []any to []string for claims["groups"]
		for _, group := range claims["groups"].([]any) {
			groups = append(groups, fmt.Sprintf("%v", group))
		}
		r.Header.Set("X-User-Groups", strings.Join(groups, ","))

		e.proxyQuery.ServeHTTP(w, r)
	}
}

func (e *Enforcer) Series(w http.ResponseWriter, r *http.Request) {
	if e.basicAuth(w, r) {
		e.proxySeries.ServeHTTP(w, r)
	}
}

func (e *Enforcer) basicAuth(w http.ResponseWriter, r *http.Request) bool {
	if *e.authUser == "" {
		return true
	}

	username, password, ok := r.BasicAuth()
	if ok {
		if username == *e.authUser && *e.authPassSha == fmt.Sprintf("%x", sha256.Sum256([]byte(password))) {
			return true
		}
		level.Info(e.logger).Log("msg", "Auth failed", "request", dumpReq(r, false), "user", username, "ip", r.RemoteAddr, "forwarded-for", r.Header.Get("X-Forwarded-For"))
		time.Sleep(3 * time.Second)
	}
	w.Header().Set("WWW-Authenticate", `Invalid token!`)
	http.Error(w, "Unauthorized", http.StatusUnauthorized)
	return false
}

// Enforces OAuth for every request and retrieves token claims (payload)
func (e *Enforcer) OAuth(w http.ResponseWriter, r *http.Request) (jwt.MapClaims, bool) {
	level.Debug(e.logger).Log("msg", fmt.Sprintf("Validating user token against OAuth endpoint: %s", *e.jwksEndpoint))
	authToken := r.Header.Get("Authorization")
	// Token doesn't exist
	if authToken == "" {
		level.Info(e.logger).Log("msg", "OAuth token not found", "request", dumpReq(r, false), "ip", r.RemoteAddr, "forwarded-for", r.Header.Get("X-Forwarded-For"))
		w.Header().Set("WWW-Authenticate", `Bearer realm="loki", error="missing_token", error_description="A valid OAuth access token is required"`)
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return nil, false
	} else {
		// Validate token
		claims, err := e.validateAuthToken(authToken)
		if err != nil {
			level.Info(e.logger).Log("msg", "OAuth token invalid", "request", dumpReq(r, false), "error", err, "ip", r.RemoteAddr, "forwarded-for", r.Header.Get("X-Forwarded-For"))
			w.Header().Set("WWW-Authenticate", `Bearer realm="loki", error="invalid_token", error_description="The OAuth access token is invalid"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return nil, false
		}

		level.Debug(e.logger).Log("msg", "OAuth token valid", "claims", fmt.Sprintf("%v", claims))
		return claims, true
	}
}

// https://github.com/golang/go/issues/34733
// It is used to cancel the request to upstream when Director sets the X-Routing-Error header
type roundTripperFilter struct {
	parent http.RoundTripper
}

func (rtf *roundTripperFilter) RoundTrip(r *http.Request) (*http.Response, error) {
	if err, ok := r.Header["X-Routing-Error"]; ok {
		return nil, fmt.Errorf("%s", err)
	}
	return rtf.parent.RoundTrip(r)
}

// Rewrite this function to integrate customized lookup logic
func (e *Enforcer) proxyFactory(enforce string) *httputil.ReverseProxy {
	// based on httputil.NewSingleHostReverseProxy()
	director := func(req *http.Request) {
		req.URL.Scheme = e.target.Scheme
		req.URL.Host = e.target.Host
		req.Host = e.target.Host

		assign, err := e.lookupUser(req)
		if err != nil {
			level.Info(e.logger).Log("msg", "Request denied", "request", dumpReq(req, false), "error", err, "ip", req.RemoteAddr, "forwarded-for", req.Header.Get("X-Forwarded-For"))
			req.Header.Set("X-Routing-Error", err.Error())
			return
		}
		if err := rewriteReq(enforce, req, assign, e.logger); err != nil {
			level.Info(e.logger).Log("msg", "Unable to rewrite request", "request", dumpReq(req, false), "error", err, "ip", req.RemoteAddr, "forwarded-for", req.Header.Get("X-Forwarded-For"))
			return
		}

		if _, ok := req.Header["User-Agent"]; !ok {
			// explicitly disable User-Agent so it's not set to default value
			req.Header.Set("User-Agent", "")
		}
		level.Debug(e.logger).Log("enforce", enforce, "request", dumpReq(req, true))
		if e.lokiUser != nil && e.lokiPass != nil {
			req.SetBasicAuth(*e.lokiUser, *e.lokiPass)
		}
	}
	return &httputil.ReverseProxy{
		Director:  director,
		Transport: &roundTripperFilter{parent: http.DefaultTransport},
		ErrorHandler: func(w http.ResponseWriter, req *http.Request, err error) {
			if s, ok := req.Header["X-Routing-Error"]; ok {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(strings.Join(s, ",") + "\n"))
				return
			}
		},
	}
}

// Looks up user and group config using X-User-Email and X-User-Groups headers
func (e *Enforcer) lookupUser(req *http.Request) (labels.Labels, error) {
	email := strings.ToLower(req.Header.Get("X-User-Email"))
	if email == "" {
		return nil, fmt.Errorf("X-User-Email header not found in request")
	}

	groupsHeader := req.Header.Get("X-User-Groups")
	var groups []string
	if groupsHeader != "" {
		for _, g := range strings.Split(groupsHeader, ",") {
			g = strings.TrimSpace(g)
			if g != "" {
				groups = append(groups, g)
			}
		}
	}

	var m map[string]string
	var found bool = false
	// Try user match first
	if u, ok := e.config.configFile.Users[email]; ok {
		m = u
	} else { // Try group match (first match wins for a user that has multiple groups)
		for _, group := range groups {
			if g, ok := e.config.configFile.Groups[group]; ok {
				m = g
				found = true
				break
			}
		}
		// INVARIANT: default group will always exist
		if !found {
			m = e.config.configFile.Groups["default"]
		}
	}

	assign := make(labels.Labels, 0, len(m))
	for k, v := range m {
		assign = append(assign, labels.Label{Name: k, Value: v})
	}

	return assign, nil
}

// Parse LogQL and add labels to series selector.
// It is parseError if query does not have series selector.
func logqlLabels(logql string, assign labels.Labels) (string, error) {
	logql = strings.TrimSpace(logql)

	parsed, err := syntax.ParseExpr(logql)
	if err != nil {
		return "", err
	}
	parsed.Walk(func(x interface{}) {
		switch me := x.(type) {
		case *syntax.MatchersExpr:
			for _, l := range assign {
				me.AppendMatchers([]*labels.Matcher{{
					Name:  l.Name,
					Type:  labels.MatchRegexp,
					Value: l.Value,
				}})
			}
		default:
			// Do nothing
		}
	})
	return parsed.String(), nil
}

// dumpReq pretty prints the request for logging
func dumpReq(req *http.Request, debug bool) string {
	if debug {
		dump, _ := httputil.DumpRequestOut(req, true)
		return string(dump)
	}

	d := ""
	if len(req.URL.RawQuery) > 0 {
		d = "?"
	}
	qs, err := url.QueryUnescape(req.URL.RawQuery)
	if err != nil {
		qs = req.URL.RawQuery
	}
	// to dump POST need to read the body
	return fmt.Sprintf("%s %s%s%s", req.Method, req.URL.Path, d, qs)
}

// rewriteReq set/add the field enforce in GET request
func rewriteReq(enforce string, req *http.Request, assign labels.Labels, logger log.Logger) error {
	if enforce != "" {
		switch req.Method {
		case "GET":
			qs := req.URL.Query()
			if err := rewriteField(enforce, req, &qs, assign, logger); err != nil {
				return err
			}
			req.URL.RawQuery = qs.Encode()
		default:
			level.Error(logger).Log("msg", "unsupported method", "method", req.Method)
			req.Header["X-Routing-Error"] = []string{fmt.Sprintf("Unsupported method %s", req.Method)}
			return fmt.Errorf(req.Header["X-Routing-Error"][0])
		}
	}
	return nil
}

// rewriteField rewrites field in the query values, or adds if it is empty/not-set
func rewriteField(field string, req *http.Request, form *url.Values, assign labels.Labels, logger log.Logger) error {
	if _, ok := (*form)[field]; ok {
		for i, m := range (*form)[field] {
			if q, err := logqlLabels(m, assign); err == nil {
				(*form)[field][i] = q
			} else {
				level.Error(logger).Log("msg", "failed to parse", field, m, "error", err)
				req.Header["X-Routing-Error"] = []string{err.Error()}
				return err
			}
		}
	} else {
		level.Error(logger).Log("msg", fmt.Sprintf("%s is empty, assigning labels", field))
		x := syntax.MatchersExpr{}
		for _, l := range assign {
			x.AppendMatchers([]*labels.Matcher{{
				Name:  l.Name,
				Type:  labels.MatchRegexp,
				Value: l.Value,
			}})
		}
		(*form)[field] = []string{x.String()}
	}

	return nil
}

// Validates JWT token and returns the claims (payload)
// Invariant: authToken is not empty
func (e *Enforcer) validateAuthToken(authToken string) (jwt.MapClaims, error) {
	authToken = strings.TrimSpace(authToken)
	if !strings.HasPrefix(authToken, "Bearer ") {
		return nil, fmt.Errorf("authorization header format unrecognized")
	}

	tokenString := strings.TrimPrefix(authToken, "Bearer ")

	// Fetch Public Key from JWKS Endpoint
	set, err := e.ar.Fetch(e.ctx, *e.jwksEndpoint)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch JWKs: %w", err)
	}

	// Parse and verify JWT
	keyfunc := func(token *jwt.Token) (any, error) {
		kid, ok := token.Header["kid"].(string)
		if !ok {
			return nil, fmt.Errorf("JWT header missing kid")
		}
		key, ok := set.LookupKeyID(kid)
		if !ok {
			return nil, fmt.Errorf("unable to find key with matching kid")
		}

		var rawKey *rsa.PublicKey
		err := key.Raw(&rawKey)
		if err != nil {
			return nil, fmt.Errorf("failed to extract raw key from JWT: %w", err)
		}
		return rawKey, nil
	}

	token, err := jwt.Parse(tokenString, keyfunc)
	if err != nil {
		return nil, fmt.Errorf("failed to validate JWT: %w", err)
	}

	return token.Claims.(jwt.MapClaims), nil
}
