package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

// Cloudflare's published test keys.
const (
	testSiteKeyPass   = "1x00000000000000000000AA"
	testSiteKeyBlock  = "2x00000000000000000000AB"
	testSecretPass    = "1x0000000000000000000000000000000AA"
	testSecretFail    = "2x0000000000000000000000000000000AA"
	turnstileTestHost = "app.sendscore.ai"
)

// fakeSiteverify stands in for Cloudflare. It answers Cloudflare's test
// secrets the way Cloudflare does (any token passes or fails, hostname
// example.com, no action), and any other secret with *reply.
func fakeSiteverify(t *testing.T, reply *string, status *int) (calls *atomic.Int32, remoteIP *atomic.Value) {
	t.Helper()
	calls, remoteIP = &atomic.Int32{}, &atomic.Value{}
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		remoteIP.Store(r.FormValue("remoteip"))
		if *status != http.StatusOK {
			w.WriteHeader(*status)
			return
		}
		switch r.FormValue("secret") {
		case testSecretPass:
			_, _ = w.Write([]byte(`{"success":true,"hostname":"example.com","error-codes":[]}`))
		case testSecretFail:
			_, _ = w.Write([]byte(`{"success":false,"error-codes":["invalid-input-response"]}`))
		default:
			_, _ = w.Write([]byte(*reply))
		}
	}))
	t.Cleanup(fake.Close)
	old := turnstileVerifyURL
	turnstileVerifyURL = fake.URL
	t.Cleanup(func() { turnstileVerifyURL = old })
	return calls, remoteIP
}

func TestTurnstileVerify(t *testing.T) {
	var reply string
	status := http.StatusOK
	calls, remoteIP := fakeSiteverify(t, &reply, &status)
	hosts := turnstileHosts("https://" + turnstileTestHost)
	good := `{"success":true,"hostname":"` + turnstileTestHost + `","action":"signin"}`

	cases := []struct {
		name            string
		siteKey, secret string
		token           string
		reply           string
		status          int
		want            turnstileResult
		wantCall        bool
	}{
		{"keys unset", "", "", "", good, 200, turnstilePass, false},
		{"pass", "site", "sec", "tok", good, 200, turnstilePass, true},
		{"cloudflare says no", "site", "sec", "tok", `{"success":false,"error-codes":["invalid-input-response"]}`, 200, turnstileFailed, true},
		{"token used twice", "site", "sec", "tok", `{"success":false,"error-codes":["timeout-or-duplicate"]}`, 200, turnstileFailed, true},
		{"wrong action", "site", "sec", "tok", `{"success":true,"hostname":"` + turnstileTestHost + `","action":"contact"}`, 200, turnstileFailed, true},
		{"no action", "site", "sec", "tok", `{"success":true,"hostname":"` + turnstileTestHost + `"}`, 200, turnstileFailed, true},
		{"wrong hostname", "site", "sec", "tok", `{"success":true,"hostname":"evil.example","action":"signin"}`, 200, turnstileFailed, true},
		{"localhost in production", "site", "sec", "tok", `{"success":true,"hostname":"localhost","action":"signin"}`, 200, turnstileFailed, true},
		{"missing token", "site", "sec", "", good, 200, turnstileMissing, false},
		{"token too long", "site", "sec", strings.Repeat("x", turnstileMaxToken+1), good, 200, turnstileFailed, false},
		{"cloudflare down", "site", "sec", "tok", good, http.StatusBadGateway, turnstileUnavailable, true},
		{"cloudflare unreadable", "site", "sec", "tok", `<html>`, 200, turnstileUnavailable, true},
		{"our secret refused", "site", "sec", "tok", `{"success":false,"error-codes":["invalid-input-secret"]}`, 200, turnstileUnavailable, true},
		{"site key without secret", "site", "", "tok", good, 200, turnstileUnavailable, false},
		{"secret without site key", "", "sec", "tok", good, 200, turnstileUnavailable, false},
		{"test keys pass", testSiteKeyPass, testSecretPass, "XXXX.DUMMY.TOKEN.XXXX", "", 200, turnstilePass, true},
		{"test keys block", testSiteKeyBlock, testSecretFail, "XXXX.DUMMY.TOKEN.XXXX", "", 200, turnstileFailed, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reply, status = tc.reply, tc.status
			before := calls.Load()
			ts := newTurnstile(tc.siteKey, tc.secret, hosts)
			got, why := ts.verify(context.Background(), tc.token, "203.0.113.7", "signin")
			if got != tc.want {
				t.Errorf("verify = %d (%s), want %d", got, why, tc.want)
			}
			if got != turnstilePass && why == "" {
				t.Error("a refusal gave no reason for the log")
			}
			if called := calls.Load() > before; called != tc.wantCall {
				t.Errorf("called Cloudflare: %v, want %v", called, tc.wantCall)
			}
			if tc.wantCall && tc.status == 200 && remoteIP.Load() != "203.0.113.7" {
				t.Errorf("remoteip = %v", remoteIP.Load())
			}
		})
	}
}

// TestTurnstileUnreachable fails closed when nothing answers at all.
func TestTurnstileUnreachable(t *testing.T) {
	fake := httptest.NewServer(http.NotFoundHandler())
	fake.Close()
	old := turnstileVerifyURL
	turnstileVerifyURL = fake.URL
	defer func() { turnstileVerifyURL = old }()

	ts := newTurnstile("site", "sec", turnstileHosts("https://"+turnstileTestHost))
	if got, why := ts.verify(context.Background(), "tok", "", "signin"); got != turnstileUnavailable {
		t.Errorf("verify = %d (%s), want unavailable", got, why)
	}
}

func TestTurnstileHosts(t *testing.T) {
	cases := map[string][]string{
		"https://" + turnstileTestHost: {turnstileTestHost},
		"https://APP.Example.com/":     {"app.example.com"},
		"":                             {"localhost", "127.0.0.1"},
		"http://localhost:8080":        {"localhost", "127.0.0.1"},
		"http://127.0.0.1:8080":        {"localhost", "127.0.0.1"},
	}
	for base, want := range cases {
		if got := turnstileHosts(base); !slices.Equal(got, want) {
			t.Errorf("turnstileHosts(%q) = %v, want %v", base, got, want)
		}
	}
}

func TestTurnstileTestSecret(t *testing.T) {
	for _, s := range []string{testSecretPass, testSecretFail, "3x0000000000000000000000000000000AA"} {
		if !newTurnstile("x", s, nil).testing() {
			t.Errorf("%s is a test secret", s)
		}
	}
	for _, s := range []string{"0x4AAAAAAAexample", testSiteKeyPass, ""} {
		if newTurnstile("x", s, nil).testing() {
			t.Errorf("%s is not a test secret", s)
		}
	}
}

// With Turnstile on, the sign-in page carries the widget and its script and
// allows Cloudflare, no other page does, and a sign-in link goes only with a
// token Cloudflare passed for this site and the sign-in form.
func TestSigninTurnstile(t *testing.T) {
	var reply string
	status := http.StatusOK
	fakeSiteverify(t, &reply, &status)
	a, _, h := newApp(t, func(c *Config) {
		c.BaseURL = "https://" + turnstileTestHost
		c.TurnstileSiteKey, c.TurnstileSecretKey = "site", "sec"
	})

	for _, path := range []string{"/signin", "/", "/upload"} {
		w := do(h, "GET", path, nil, "")
		page := path == "/signin"
		body, csp := w.Body.String(), w.Header().Get("Content-Security-Policy")
		if strings.Contains(body, `data-turnstile="site" data-turnstile-action="signin"`) != page || strings.Contains(body, "/assets/turnstile.js") != page {
			t.Errorf("GET %s: widget shown %v", path, !page)
		}
		if strings.Contains(csp, "frame-src https://challenges.cloudflare.com") != page || strings.Contains(csp, "script-src 'self' https://challenges.cloudflare.com") != page {
			t.Errorf("GET %s: policy %q", path, csp)
		}
	}
	if w := do(h, "GET", "/assets/turnstile.js", nil, ""); w.Code != 200 {
		t.Errorf("turnstile.js = %d", w.Code)
	}

	good := `{"success":true,"hostname":"` + turnstileTestHost + `","action":"signin"}`
	cases := []struct {
		name, token, reply string
		status, code       int
		sent               bool
	}{
		{"no token", "", good, 200, http.StatusBadRequest, false},
		{"cloudflare says no", "tok", `{"success":false,"error-codes":["invalid-input-response"]}`, 200, http.StatusBadRequest, false},
		{"wrong hostname", "tok", `{"success":true,"hostname":"evil.example","action":"signin"}`, 200, http.StatusBadRequest, false},
		{"wrong action", "tok", `{"success":true,"hostname":"` + turnstileTestHost + `","action":"contact"}`, 200, http.StatusBadRequest, false},
		{"cloudflare down", "tok", good, http.StatusBadGateway, http.StatusServiceUnavailable, false},
		{"pass", "tok", good, 200, http.StatusOK, true},
	}
	for _, tc := range cases {
		reply, status = tc.reply, tc.status
		before := mailer(a).count()
		req := request("POST", "/signin", strings.NewReader(url.Values{"email": {"reader@example.com"}, "csrf": {testCSRF}, turnstileField: {tc.token}}.Encode()),
			"application/x-www-form-urlencoded", "")
		req.Header.Set("Origin", "https://"+turnstileTestHost)
		w := serve(h, req)
		if w.Code != tc.code {
			t.Errorf("%s: status %d, want %d: %s", tc.name, w.Code, tc.code, w.Body)
		}
		if sent := mailer(a).count() > before; sent != tc.sent {
			t.Errorf("%s: sent %v", tc.name, sent)
		}
		if !tc.sent && !strings.Contains(w.Body.String(), `value="reader@example.com"`) {
			t.Errorf("%s: the form did not come back with the address", tc.name)
		}
	}
}
