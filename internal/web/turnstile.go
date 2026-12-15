package web

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Cloudflare Turnstile on the sign-in form, where anyone can ask this server
// to email a sign-in link. The widget (assets/turnstile.js) puts a token in
// the form; signin asks Cloudflare about it before anything is counted or
// sent. Config.TurnstileSiteKey and Config.TurnstileSecretKey come from
// TURNSTILE_SITE_KEY and TURNSTILE_SECRET_KEY (main.go).
//
// With neither key set (local development, or an instance that doesn't want
// it) Turnstile is off: no widget, and nothing is checked. With only one of
// them set the app refuses to start, and should it run anyway, the form is
// refused, since the widget can't work or its tokens can't be checked.
//
// A token counts only when Cloudflare says it passed, it was solved on this
// site (the host of SENDSCORE_BASE_URL, or localhost when that is local), and
// it was solved for the sign-in form (the widget's action). When Cloudflare
// can't be reached or answers nonsense, the form is refused: a check that
// fails open is no check while Cloudflare is down.

const (
	// turnstileField is the hidden input the widget adds to its form.
	turnstileField = "cf-turnstile-response"
	// turnstileMaxToken is the longest token Cloudflare issues.
	turnstileMaxToken = 2048
	// turnstileTimeout bounds one siteverify call.
	turnstileTimeout = 5 * time.Second
)

// turnstileVerifyURL is a var so tests can point it at a fake.
var turnstileVerifyURL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"

// turnstileTestSecret matches Cloudflare's published test secrets, which
// answer for any token with hostname example.com and no action.
var turnstileTestSecret = regexp.MustCompile(`^[123]x0{31}AA$`)

// turnstileResult is what a check found.
type turnstileResult int

const (
	turnstilePass turnstileResult = iota
	// turnstileMissing: the form came without a token. The widget never ran,
	// usually because a content blocker stopped Cloudflare's script.
	turnstileMissing
	// turnstileUnavailable: the token couldn't be checked. Cloudflare
	// couldn't be reached, answered nonsense, or turned our secret down, or
	// only one of the two keys is set.
	turnstileUnavailable
	// turnstileFailed: Cloudflare turned the token down, or it was solved on
	// another site or for another form.
	turnstileFailed
)

type turnstile struct {
	siteKey string
	secret  string
	hosts   []string // hostnames a token may be solved on
	client  *http.Client
}

func newTurnstile(siteKey, secret string, hosts []string) turnstile {
	return turnstile{
		siteKey: strings.TrimSpace(siteKey),
		secret:  strings.TrimSpace(secret),
		hosts:   hosts,
		client:  &http.Client{Timeout: turnstileTimeout},
	}
}

// turnstileHosts is where a token may be solved: the host of base, or
// localhost and 127.0.0.1 when base is local or unset.
func turnstileHosts(base string) []string {
	host := ""
	if u, err := url.Parse(strings.TrimSpace(base)); err == nil {
		host = strings.ToLower(u.Hostname())
	}
	if host != "" && host != "localhost" && host != "127.0.0.1" {
		return []string{host}
	}
	return []string{"localhost", "127.0.0.1"}
}

// on reports whether the forms show the widget.
func (t turnstile) on() bool { return t.siteKey != "" }

// off reports whether Turnstile is off: neither key is set.
func (t turnstile) off() bool { return t.siteKey == "" && t.secret == "" }

// halfSet reports whether only one key is set, so every form is refused.
func (t turnstile) halfSet() bool { return (t.siteKey == "") != (t.secret == "") }

// testing reports whether the secret is one of Cloudflare's test secrets.
func (t turnstile) testing() bool { return turnstileTestSecret.MatchString(t.secret) }

// logState says at startup what Turnstile will do.
func (t turnstile) logState(log *slog.Logger) {
	switch {
	case t.halfSet():
		log.Error("TURNSTILE_SITE_KEY and TURNSTILE_SECRET_KEY must both be set; the sign-in form is refused until they are")
	case t.off():
		log.Info("turnstile off: TURNSTILE_SITE_KEY and TURNSTILE_SECRET_KEY are not set")
	case t.testing():
		log.Warn("turnstile uses one of Cloudflare's test secrets, so it does not tell people from bots")
	default:
		log.Info("turnstile enabled", "hosts", strings.Join(t.hosts, ","))
	}
}

// verify checks a token for the form named action. It returns turnstilePass,
// or what went wrong and a reason for the log (never shown to the visitor).
func (t turnstile) verify(ctx context.Context, token, ip, action string) (turnstileResult, string) {
	switch {
	case t.off():
		return turnstilePass, ""
	case t.halfSet():
		return turnstileUnavailable, "turnstile has only one of its two keys"
	case token == "":
		return turnstileMissing, "no turnstile token"
	case len(token) > turnstileMaxToken:
		return turnstileFailed, "turnstile token too long"
	}
	form := url.Values{"secret": {t.secret}, "response": {token}}
	if a, err := netip.ParseAddr(ip); err == nil {
		form.Set("remoteip", a.String())
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, turnstileVerifyURL, strings.NewReader(form.Encode()))
	if err != nil {
		return turnstileUnavailable, "turnstile request: " + err.Error()
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := t.client.Do(req)
	if err != nil {
		return turnstileUnavailable, "turnstile unreachable: " + err.Error()
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return turnstileUnavailable, "turnstile answered " + resp.Status
	}
	var out struct {
		Success  bool     `json:"success"`
		Hostname string   `json:"hostname"`
		Action   string   `json:"action"`
		Errors   []string `json:"error-codes"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out); err != nil {
		return turnstileUnavailable, "turnstile answer unreadable"
	}
	if !out.Success {
		why := "turnstile rejected " + strings.Join(out.Errors, ",")
		for _, code := range out.Errors {
			// Our own fault or Cloudflare's, not the visitor's.
			if code == "missing-input-secret" || code == "invalid-input-secret" || code == "internal-error" {
				return turnstileUnavailable, why
			}
		}
		return turnstileFailed, why
	}
	if t.testing() {
		// Test secrets pass anyone, so there is nothing more to check.
		return turnstilePass, ""
	}
	if !slices.Contains(t.hosts, strings.ToLower(out.Hostname)) {
		return turnstileFailed, "turnstile hostname " + out.Hostname
	}
	if out.Action != action {
		return turnstileFailed, "turnstile action " + out.Action
	}
	return turnstilePass, ""
}
