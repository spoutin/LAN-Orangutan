package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/spoutin/LAN-Orangutan/internal/auth"
	"github.com/spoutin/LAN-Orangutan/internal/config"
	"github.com/spoutin/LAN-Orangutan/internal/storage"
	"github.com/spoutin/LAN-Orangutan/internal/types"
	"golang.org/x/crypto/bcrypt"
)

const testPassword = "test-password"

// newTestHandler builds a web handler backed by throwaway storage.
func newTestHandler(t *testing.T, password string) (*Handler, *auth.Authenticator) {
	t.Helper()

	dir := t.TempDir()
	store, err := storage.New(filepath.Join(dir, "devices.json"), filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatalf("storage.New: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	cfg := config.Default()
	cfg.Server.Password = password

	authn, err := auth.New(password, time.Hour, auth.WithBcryptCost(bcrypt.MinCost))
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}

	return NewHandler(store, cfg, authn, "test"), authn
}

func TestLoginPageRenders(t *testing.T) {
	h, _ := newTestHandler(t, testPassword)

	rec := httptest.NewRecorder()
	h.HandleLogin(rec, httptest.NewRequest(http.MethodGet, auth.LoginPath, nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("login page status = %d, want 200", rec.Code)
	}

	body := rec.Body.String()
	if !strings.Contains(body, `name="password"`) {
		t.Error("login page should contain a password field")
	}
	if !strings.Contains(body, `type="password"`) {
		t.Error("the password field should mask what is typed")
	}
}

func TestLoginPageRedirectsWhenNoPasswordConfigured(t *testing.T) {
	h, _ := newTestHandler(t, "")

	rec := httptest.NewRecorder()
	h.HandleLogin(rec, httptest.NewRequest(http.MethodGet, auth.LoginPath, nil))

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want a redirect when there is nothing to sign in to", rec.Code)
	}
}

// postLogin submits the login form with the given password.
func postLogin(t *testing.T, h *Handler, password string) *httptest.ResponseRecorder {
	t.Helper()

	form := url.Values{"password": {password}}
	req := httptest.NewRequest(http.MethodPost, auth.LoginPath, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "192.168.1.9:5000"

	rec := httptest.NewRecorder()
	h.HandleLogin(rec, req)
	return rec
}

func TestSuccessfulLoginSetsCookieAndRedirects(t *testing.T) {
	h, _ := newTestHandler(t, testPassword)

	rec := postLogin(t, h, testPassword)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want a redirect after signing in", rec.Code)
	}
	if got := rec.Header().Get("Location"); got != "/" {
		t.Errorf("redirected to %q, want the dashboard", got)
	}

	cookies := rec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("a successful login should set a session cookie")
	}
	if cookies[0].Name != auth.SessionCookie {
		t.Errorf("cookie name = %q, want %q", cookies[0].Name, auth.SessionCookie)
	}
	if cookies[0].Value == "" {
		t.Error("the session cookie should carry a token")
	}
}

func TestFailedLoginShowsErrorAndSetsNoCookie(t *testing.T) {
	h, _ := newTestHandler(t, testPassword)

	rec := postLogin(t, h, "wrong-password")

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401 for a rejected password", rec.Code)
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Fatal("a failed login must not set a session cookie")
	}
	if !strings.Contains(rec.Body.String(), "Incorrect password") {
		t.Error("the page should tell the user the password was wrong")
	}
}

func TestFailedLoginDoesNotEchoTheAttempt(t *testing.T) {
	h, _ := newTestHandler(t, testPassword)

	const attempt = "my-secret-guess"
	body := postLogin(t, h, attempt).Body.String()

	// Reflecting the attempted password back into the page would leak it into
	// browser history and any shared screenshot.
	if strings.Contains(body, attempt) {
		t.Error("the failed attempt must not be echoed back into the page")
	}
}

func TestLockoutMessageAfterRepeatedFailures(t *testing.T) {
	h, _ := newTestHandler(t, testPassword)

	var last *httptest.ResponseRecorder
	for i := 0; i < 6; i++ {
		last = postLogin(t, h, "wrong-password")
	}

	if !strings.Contains(last.Body.String(), "Too many failed attempts") {
		t.Error("after repeated failures the page should explain the lockout")
	}
}

func TestLogoutClearsCookieAndRedirects(t *testing.T) {
	h, authn := newTestHandler(t, testPassword)

	token, ok := authn.Login("192.168.1.9:5000", testPassword)
	if !ok {
		t.Fatal("login failed")
	}

	req := httptest.NewRequest(http.MethodPost, auth.LogoutPath, nil)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookie, Value: token})
	rec := httptest.NewRecorder()

	h.HandleLogout(rec, req)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want a redirect after signing out", rec.Code)
	}
	if got := rec.Header().Get("Location"); got != auth.LoginPath {
		t.Errorf("redirected to %q, want the login page", got)
	}

	cookies := rec.Result().Cookies()
	if len(cookies) == 0 || cookies[0].MaxAge >= 0 {
		t.Error("signing out should expire the session cookie")
	}

	// The session must be dead server side, not just cleared in the browser.
	after := httptest.NewRequest(http.MethodGet, "/", nil)
	after.AddCookie(&http.Cookie{Name: auth.SessionCookie, Value: token})
	rec2 := httptest.NewRecorder()
	authn.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rec2, after)

	if rec2.Code == http.StatusOK {
		t.Error("the old token should be rejected after signing out")
	}
}

func TestLogoutRejectsGETAndTemplatesUsePOSTForm(t *testing.T) {
	h, authn := newTestHandler(t, testPassword)

	token, ok := authn.Login("192.168.1.9:5000", testPassword)
	if !ok {
		t.Fatal("login failed")
	}

	req := httptest.NewRequest(http.MethodGet, auth.LogoutPath, nil)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookie, Value: token})
	rec := httptest.NewRecorder()

	h.HandleLogout(rec, req)

	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /logout status = %d, want 405", rec.Code)
	}

	// Session must remain valid after rejected GET /logout.
	after := httptest.NewRequest(http.MethodGet, "/", nil)
	after.AddCookie(&http.Cookie{Name: auth.SessionCookie, Value: token})
	rec2 := httptest.NewRecorder()
	authn.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rec2, after)
	if rec2.Code != http.StatusOK {
		t.Errorf("GET /logout should not invalidate active session, got %d", rec2.Code)
	}

	// Check rendered pages use POST form instead of GET link for /logout.
	for _, tc := range []struct {
		name string
		call func(http.ResponseWriter, *http.Request)
		path string
	}{
		{"index", h.handleIndex, "/"},
		{"scans", h.handleScans, "/scans"},
		{"settings", h.handleSettings, "/settings"},
	} {
		pageRec := httptest.NewRecorder()
		tc.call(pageRec, httptest.NewRequest(http.MethodGet, tc.path, nil))
		body := pageRec.Body.String()
		if strings.Contains(body, `href="/logout"`) {
			t.Errorf("%s page still renders GET href=\"/logout\"", tc.name)
		}
		if !strings.Contains(body, `action="/logout"`) {
			t.Errorf("%s page missing POST form action=\"/logout\"", tc.name)
		}
	}
}

func TestLoginRejectsUnsupportedMethod(t *testing.T) {
	h, _ := newTestHandler(t, testPassword)

	rec := httptest.NewRecorder()
	h.HandleLogin(rec, httptest.NewRequest(http.MethodDelete, auth.LoginPath, nil))

	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", rec.Code)
	}
}

// TestDashboardIsProtected checks the whole route wiring the way the server
// assembles it, rather than testing the middleware in isolation.
func TestDashboardIsProtected(t *testing.T) {
	h, authn := newTestHandler(t, testPassword)

	mux := http.NewServeMux()
	mux.Handle("/", authn.Middleware(reached()))
	mux.Handle("/static/", h.StaticHandler())
	mux.HandleFunc(auth.LoginPath, h.HandleLogin)

	tests := []struct {
		name       string
		path       string
		wantStatus int
	}{
		{"dashboard requires a session", "/", http.StatusSeeOther},
		{"settings requires a session", "/settings", http.StatusSeeOther},
		{"login page stays reachable", auth.LoginPath, http.StatusOK},
		{"stylesheet stays reachable", "/static/style.css", http.StatusOK},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tt.path, nil))

			if rec.Code != tt.wantStatus {
				t.Errorf("GET %s = %d, want %d", tt.path, rec.Code, tt.wantStatus)
			}
		})
	}
}

// reached stands in for the dashboard when the test cares about whether a
// request got through the middleware, not about what the page renders.
// Rendering the real dashboard shells out to network tools, which does not
// belong in a test of the authentication wiring.
func reached() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
}

func TestDashboardReachableAfterSignIn(t *testing.T) {
	_, authn := newTestHandler(t, testPassword)

	mux := http.NewServeMux()
	mux.Handle("/", authn.Middleware(reached()))

	token, ok := authn.Login("192.168.1.9:5000", testPassword)
	if !ok {
		t.Fatal("login failed")
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookie, Value: token})
	rec := httptest.NewRecorder()

	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("dashboard status = %d, want 200 once signed in", rec.Code)
	}
}

func TestDashboardOpenWhenNoPasswordSet(t *testing.T) {
	_, authn := newTestHandler(t, "")

	mux := http.NewServeMux()
	mux.Handle("/", authn.Middleware(reached()))

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("dashboard status = %d, want 200 when no password is configured", rec.Code)
	}
}

// --- First run setup ---------------------------------------------------

// newSetupHandler builds a handler in the first run state, plus a pointer to
// wherever a saved password hash ends up.
func newSetupHandler(t *testing.T) (*Handler, *auth.Authenticator, *string) {
	t.Helper()

	h, authn := newTestHandler(t, "")
	authn.SetSetupRequired(true)

	var saved string
	return h, authn, &saved
}

func setupHandler(h *Handler, saved *string) http.HandlerFunc {
	return h.HandleSetup(func(hash string) error {
		*saved = hash
		return nil
	})
}

// postSetup submits the setup form.
func postSetup(h *Handler, saved *string, password, confirm string) *httptest.ResponseRecorder {
	form := url.Values{"password": {password}, "confirm": {confirm}}
	req := httptest.NewRequest(http.MethodPost, auth.SetupPath, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "192.168.1.9:5000"

	rec := httptest.NewRecorder()
	setupHandler(h, saved)(rec, req)
	return rec
}

func TestSetupPageShownOnFirstRun(t *testing.T) {
	h, _, saved := newSetupHandler(t)

	rec := httptest.NewRecorder()
	setupHandler(h, saved)(rec, httptest.NewRequest(http.MethodGet, auth.SetupPath, nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("setup page status = %d, want 200", rec.Code)
	}

	body := rec.Body.String()
	if !strings.Contains(body, "Create a password") {
		t.Error("the setup page should ask the user to create a password")
	}
	if !strings.Contains(body, `name="confirm"`) {
		t.Error("the setup page should ask for confirmation")
	}
}

func TestEverythingRedirectsToSetupOnFirstRun(t *testing.T) {
	h, authn, saved := newSetupHandler(t)

	mux := http.NewServeMux()
	mux.Handle("/", authn.Middleware(reached()))
	mux.Handle("/static/", h.StaticHandler())
	mux.HandleFunc(auth.SetupPath, setupHandler(h, saved))
	mux.HandleFunc(auth.LoginPath, h.HandleLogin)

	tests := []struct {
		name       string
		path       string
		wantStatus int
		wantLoc    string
	}{
		{"dashboard goes to setup", "/", http.StatusSeeOther, auth.SetupPath},
		{"settings goes to setup", "/settings", http.StatusSeeOther, auth.SetupPath},
		{"login goes to setup", auth.LoginPath, http.StatusSeeOther, auth.SetupPath},
		{"setup itself is reachable", auth.SetupPath, http.StatusOK, ""},
		{"stylesheet is reachable", "/static/style.css", http.StatusOK, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tt.path, nil))

			if rec.Code != tt.wantStatus {
				t.Errorf("GET %s = %d, want %d", tt.path, rec.Code, tt.wantStatus)
			}
			if tt.wantLoc != "" {
				if got := rec.Header().Get("Location"); got != tt.wantLoc {
					t.Errorf("GET %s redirected to %q, want %q", tt.path, got, tt.wantLoc)
				}
			}
		})
	}
}

func TestAPIRefusedDuringSetup(t *testing.T) {
	_, authn, _ := newSetupHandler(t)

	mux := http.NewServeMux()
	mux.Handle("/api/", authn.Middleware(reached()))

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/devices", nil))

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("API during setup = %d, want 401", rec.Code)
	}
}

func TestSetupCreatesPasswordAndSignsIn(t *testing.T) {
	h, authn, saved := newSetupHandler(t)

	rec := postSetup(h, saved, "a-good-password", "a-good-password")

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want a redirect after setup", rec.Code)
	}
	if got := rec.Header().Get("Location"); got != "/" {
		t.Errorf("redirected to %q, want the dashboard", got)
	}

	if !authn.Enabled() {
		t.Error("a password should exist after setup")
	}
	if authn.NeedsSetup() {
		t.Error("setup should be complete")
	}

	// Signed straight in rather than bounced to a login form.
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Name != auth.SessionCookie {
		t.Error("completing setup should sign the user in")
	}
}

func TestSetupPersistsTheHash(t *testing.T) {
	h, _, saved := newSetupHandler(t)

	postSetup(h, saved, "a-good-password", "a-good-password")

	if *saved == "" {
		t.Fatal("the new password should have been handed over for saving")
	}
	if strings.Contains(*saved, "a-good-password") {
		t.Error("what gets saved must be a hash, not the password itself")
	}
	if !strings.HasPrefix(*saved, "$2") {
		t.Errorf("saved value %q does not look like a bcrypt hash", *saved)
	}
}

func TestSetupRejectsMismatchedConfirmation(t *testing.T) {
	h, authn, saved := newSetupHandler(t)

	rec := postSetup(h, saved, "a-good-password", "a-different-password")

	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "do not match") {
		t.Error("the page should say the passwords do not match")
	}
	if authn.Enabled() {
		t.Error("no password should have been set")
	}
	if *saved != "" {
		t.Error("nothing should have been saved")
	}
}

func TestSetupRejectsShortPassword(t *testing.T) {
	h, authn, saved := newSetupHandler(t)

	short := strings.Repeat("a", auth.MinPasswordLength-1)
	rec := postSetup(h, saved, short, short)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
	if authn.Enabled() {
		t.Error("a too-short password should not be accepted")
	}
}

func TestSetupCannotBeUsedTwice(t *testing.T) {
	h, authn, saved := newSetupHandler(t)

	postSetup(h, saved, "first-password", "first-password")
	firstHash := *saved

	// A second attempt must not be able to take the account over.
	rec := postSetup(h, saved, "attacker-password", "attacker-password")

	if rec.Code != http.StatusSeeOther {
		t.Errorf("status = %d, want a redirect away from setup", rec.Code)
	}
	if *saved != firstHash {
		t.Error("the stored password must not be overwritten by a second setup attempt")
	}
	if _, ok := authn.Login("192.168.1.9:5000", "attacker-password"); ok {
		t.Fatal("the second password must not work")
	}
	if _, ok := authn.Login("192.168.1.9:5000", "first-password"); !ok {
		t.Error("the original password should still work")
	}
}

func TestSetupReportsSaveFailure(t *testing.T) {
	h, _, _ := newSetupHandler(t)

	failing := h.HandleSetup(func(string) error {
		return fmt.Errorf("disk is full")
	})

	form := url.Values{"password": {"a-good-password"}, "confirm": {"a-good-password"}}
	req := httptest.NewRequest(http.MethodPost, auth.SetupPath, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	failing(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500 when the password cannot be saved", rec.Code)
	}
	// Silently carrying on would lose the password at the next restart.
	if !strings.Contains(rec.Body.String(), "disk is full") {
		t.Error("the user should be told why the password could not be saved")
	}
}

func TestNoSetupWhenPasswordAlreadyConfigured(t *testing.T) {
	h, _ := newTestHandler(t, testPassword)

	var saved string
	rec := httptest.NewRecorder()
	setupHandler(h, &saved)(rec, httptest.NewRequest(http.MethodGet, auth.SetupPath, nil))

	if rec.Code != http.StatusSeeOther {
		t.Errorf("status = %d, want a redirect when a password already exists", rec.Code)
	}
}

func TestIndexPageRendersWithTelemetry(t *testing.T) {
	h, _ := newTestHandler(t, "")
	dev := types.Device{
		IP:                "192.168.1.50",
		MAC:               "aa:bb:cc:dd:ee:ff",
		Hostname:          "Pixel-8",
		Vendor:            "Google",
		Type:              "Phone",
		SSID:              "Home-IoT",
		APName:            "Living Room AP",
		RadioBand:         "5GHz",
		Channel:           36,
		WiFiStandard:      "Wi-Fi 6",
		Signal:            -65,
		SignalQuality:     85,
		RxRate:            600,
		TxRate:            866,
		RxBytes:           1048576,
		TxBytes:           2097152,
		AssociationUptime: 3600,
		UniFiModel:        "U6-Pro",
		UniFiName:         "Living Room Device",
		RouterSource:      "OPNsense",
		RouterInterface:   "lan",
		LeaseExpires:      time.Now().Add(2 * time.Hour),
		LeaseLifetime:     7200,
		RouterNotes:       "Static Mapping",
		FirstSeen:         time.Now().Add(-24 * time.Hour),
		LastSeen:          time.Now(),
	}
	if err := h.store.UpdateDevice(&dev); err != nil {
		t.Fatalf("UpdateDevice: %v", err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	h.handleIndex(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("HandleIndex status = %d, want 200", rec.Code)
	}

	body := rec.Body.String()
	for _, expected := range []string{
		"col-mac",
		"device-subrow",
		"Home-IoT",
		"ssid-badge",
		"device-sidebar",
		"sb-wireless-card",
		"sb-router-card",
		"sb-hardware-card",
		"sb-mac-address",
		"sb-last-deep-scan",
		"sb-deep-rescan-btn",
		"sb-edit-card",
		`data-ssid="Home-IoT"`,
		`data-ap-name="Living Room AP"`,
		`data-radio-band="5GHz"`,
		`data-channel="36"`,
		`data-signal="-65"`,
		`data-unifi-model="U6-Pro"`,
		`data-unifi-name="Living Room Device"`,
		"sb-unifi-name",
		`data-router-source="OPNsense"`,
		`data-router-interface="lan"`,
		`data-router-notes="Static Mapping"`,
		"sb-traffic-card",
		"sb-netflow-card",
		"connection-strip-right",
		"traffic-modal",
		"traffic-chart.js",
		"refresh-countdown",
		"data-next-scan-unix",
		"data-scan-interval",
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("expected body to contain %q", expected)
		}
	}

	// Verify old columns Assignment and Type were removed from table headers
	for _, removed := range []string{
		`<th class="col-assignment"`,
		`<th class="col-type"`,
	} {
		if strings.Contains(body, removed) {
			t.Errorf("expected header %q to be removed from table", removed)
		}
	}
}

func TestIndexPageDeviceNameFallback(t *testing.T) {
	h, _ := newTestHandler(t, "")

	// Dev 1: CustomHostname overrides both normal Hostname and UniFiName
	d1 := types.Device{
		IP:             "192.168.1.10",
		MAC:            "00:11:22:33:44:01",
		Hostname:       "dns-host-1",
		CustomHostname: "Custom Override 1",
		UniFiName:      "unifi-name-1",
		FirstSeen:      time.Now(),
		LastSeen:       time.Now(),
	}
	// Dev 2: Normal Hostname takes priority over UniFiName when CustomHostname is empty
	d2 := types.Device{
		IP:        "192.168.1.11",
		MAC:       "00:11:22:33:44:02",
		Hostname:  "dns-host-2",
		UniFiName: "unifi-name-2",
		FirstSeen: time.Now(),
		LastSeen:  time.Now(),
	}
	// Dev 3: UniFiName used as fallback when CustomHostname and Hostname are empty
	d3 := types.Device{
		IP:        "192.168.1.12",
		MAC:       "00:11:22:33:44:03",
		UniFiName: "UniFi Fallback 3",
		FirstSeen: time.Now(),
		LastSeen:  time.Now(),
	}

	for _, d := range []*types.Device{&d1, &d2, &d3} {
		if err := h.store.UpdateDevice(d); err != nil {
			t.Fatalf("UpdateDevice: %v", err)
		}
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	h.handleIndex(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("HandleIndex status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()

	if !strings.Contains(body, `data-unifi-name="unifi-name-1"`) {
		t.Errorf("expected data-unifi-name attribute on device 1")
	}
	if !strings.Contains(body, "Custom Override 1") {
		t.Errorf("expected Custom Override 1 to be rendered for device 1")
	}
	if !strings.Contains(body, "dns-host-2") {
		t.Errorf("expected dns-host-2 to be rendered for device 2")
	}
	if !strings.Contains(body, "UniFi Fallback 3") {
		t.Errorf("expected UniFi Fallback 3 to be rendered for device 3")
	}
}

func TestIndexPageRendersServiceDetailsModal(t *testing.T) {
	h, _ := newTestHandler(t, "")
	dev := types.Device{IP: "192.168.1.60", Hostname: "nas", FirstSeen: time.Now(), LastSeen: time.Now()}
	if err := h.store.UpdateDevice(&dev); err != nil {
		t.Fatalf("UpdateDevice: %v", err)
	}
	if err := h.store.UpdateOpenPorts(dev.IP, []int{22, 443}, []types.OpenService{{Port: 22, Name: "ssh", Version: "OpenSSH 9.2p1"}, {Port: 443, Name: "https"}}); err != nil {
		t.Fatalf("UpdateOpenPorts: %v", err)
	}

	rec := httptest.NewRecorder()
	h.handleIndex(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	body := rec.Body.String()
	for _, expected := range []string{"service-details-modal", "View services", "Open services"} {
		if !strings.Contains(body, expected) {
			t.Errorf("expected body to contain %q", expected)
		}
	}
	rawServices := extractSingleQuotedAttr(t, body, "data-open-services")
	if !strings.Contains(rawServices, `{"port":22,`) {
		t.Errorf("expected decoded data-open-services to contain port 22 entry, got %q", rawServices)
	}
}

func TestIndexPageKeepsDeviceIndicatorsOutOfHostnameCell(t *testing.T) {
	h, _ := newTestHandler(t, "")
	dev := types.Device{
		IP:              "192.168.1.61",
		Hostname:        "a-hostname-that-is-long-enough-to-need-the-full-column",
		NetworkName:     "Home",
		Notes:           "Managed by the family",
		AnsibleManaged:  true,
		DetectedSSHPort: 2222,
		FirstSeen:       time.Now(),
		LastSeen:        time.Now(),
	}
	if err := h.store.UpdateDevice(&dev); err != nil {
		t.Fatalf("UpdateDevice: %v", err)
	}

	rec := httptest.NewRecorder()
	h.handleIndex(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	body := rec.Body.String()

	hostnameStart := strings.Index(body, `<td class="col-hostname hostname-cell"`)
	networkStart := strings.Index(body, `<td class="col-network network-cell"`)
	macStart := strings.Index(body, `<td class="col-mac mac-cell"`)
	if hostnameStart < 0 || networkStart < 0 || macStart < 0 {
		t.Fatal("expected hostname, network, and mac cells")
	}
	if strings.Contains(body[hostnameStart:networkStart], "ssh-indicator") || strings.Contains(body[hostnameStart:networkStart], "notes-indicator") || strings.Contains(body[hostnameStart:networkStart], "ansible-indicator") {
		t.Error("device status indicators should not consume hostname column space")
	}
	if !strings.Contains(body[networkStart:macStart], "notes-indicator") {
		t.Error("network cell should contain notes-indicator")
	}
	stripStart := strings.Index(body, `class="device-connection-strip"`)
	if stripStart < 0 {
		t.Fatal("expected device-connection-strip")
	}
	for _, indicator := range []string{"ssh-indicator", "ansible-indicator"} {
		if !strings.Contains(body[stripStart:], indicator) {
			t.Errorf("connection strip should contain %q", indicator)
		}
	}
}

func TestIndexPageRendersDirtySidebarSaveBar(t *testing.T) {
	h, _ := newTestHandler(t, "")

	rec := httptest.NewRecorder()
	h.handleIndex(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	body := rec.Body.String()
	for _, expected := range []string{"id=\"sb-save-bar\"", "id=\"sb-floating-save\"", "Save Changes"} {
		if !strings.Contains(body, expected) {
			t.Errorf("expected device sidebar to contain %q", expected)
		}
	}
}

func TestIndexPageRendersDeviceTableAndSortReset(t *testing.T) {
	h, _ := newTestHandler(t, "")

	rec := httptest.NewRecorder()
	h.handleIndex(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	body := rec.Body.String()
	for _, expected := range []string{`id="devices-table"`, `data-sort="ip"`, `id="reset-device-sort"`, "Reset sort"} {
		if !strings.Contains(body, expected) {
			t.Errorf("expected device table to contain %q", expected)
		}
	}
	if strings.Contains(body, `<th class="col-status"`) {
		t.Errorf("expected state column header to be removed from table")
	}
}

func TestIndexPageRendersOSColumnAndModalControls(t *testing.T) {
	h, _ := newTestHandler(t, "")
	device := &types.Device{
		IP:        "192.168.1.50",
		MAC:       "00:11:22:33:44:55",
		Hostname:  "test-box",
		OS:        "Ubuntu Linux",
		OSVersion: "22.04",
		OSFamily:  "Linux",
	}
	if err := h.store.UpdateDevice(device); err != nil {
		t.Fatalf("UpdateDevice: %v", err)
	}

	rec := httptest.NewRecorder()
	h.handleIndex(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	body := rec.Body.String()
	for _, expected := range []string{
		`<th class="col-os" data-sort="os"`,
		`class="col-os os-cell"`,
		`class="os-icon"`,
		`id="sb-os"`,
		`id="sb-os-version"`,
		`id="detail-os"`,
		`id="detail-os-version"`,
		`id="edit-custom-os"`,
		`id="sb-edit-custom-os"`,
		`/static/os-presentation.js`,
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("expected index page to contain %q", expected)
		}
	}
}

func TestIndexPageRendersFloatingSaveAsPageOverlay(t *testing.T) {
	h, _ := newTestHandler(t, "")

	rec := httptest.NewRecorder()
	h.handleIndex(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	body := rec.Body.String()
	bodyEnd := strings.Index(body, `</body>`)
	saveBar := strings.Index(body, `id="sb-save-bar"`)
	if bodyEnd < 0 || saveBar < 0 {
		t.Fatal("expected page body and floating save bar")
	}
	footerStart := strings.LastIndex(body[:bodyEnd], `<footer`)
	footerEndOffset := strings.Index(body[footerStart:bodyEnd], `</footer>`)
	if footerStart < 0 || footerEndOffset < 0 {
		t.Fatal("expected page footer")
	}
	footerEnd := footerStart + footerEndOffset + len(`</footer>`)
	if saveBar < footerEnd {
		t.Error("floating save bar must be rendered after the page footer, outside filtered content containers")
	}
}

func TestScansPageOmitsConfiguredNetworkInterface(t *testing.T) {
	h, _ := newTestHandler(t, "")
	var rendered bytes.Buffer
	data := PageData{Networks: []NetworkView{{Network: types.Network{
		CIDR:         "10.42.0.0/24",
		Interface:    "eth0",
		FriendlyName: "Home",
	}}}}
	if err := h.templates.ExecuteTemplate(&rendered, "scans.html", data); err != nil {
		t.Fatalf("render scans: %v", err)
	}
	body := rendered.String()

	if !strings.Contains(body, "10.42.0.0/24") {
		t.Error("configured network CIDR should remain visible")
	}
	if strings.Contains(body, "eth0") {
		t.Error("configured network interface should not be shown in the network list")
	}
}

func TestSettingsPageRendersAPITokensSection(t *testing.T) {
	h, _ := newTestHandler(t, "")
	rec := httptest.NewRecorder()
	h.handleSettings(rec, httptest.NewRequest(http.MethodGet, "/settings", nil))
	body := rec.Body.String()

	for _, expected := range []string{
		`API Tokens`,
		`id="tokens-table"`,
		`id="generate-token-btn"`,
		`id="token-created-modal"`,
		`id="token-create-modal"`,
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("expected settings page to contain %q", expected)
		}
	}
}

func TestIndexPageRendersSwitchConnection(t *testing.T) {
	h, _ := newTestHandler(t, "")
	poeWatts := 8.2
	dev := types.Device{
		IP:              "192.168.1.60",
		MAC:             "aa:bb:cc:dd:ee:60",
		Hostname:        "wired-device",
		SSID:            "Iot",
		SwitchName:      "switchy",
		SwitchHost:      "10.0.0.2",
		SwitchPort:      "gi1/23",
		SwitchVLAN:      3,
		SwitchLinkState: "up",
		SwitchLinkSpeed: 1000,
		SwitchDuplex:    "full",
		SwitchPoEWatts:  &poeWatts,
		SwitchUpdatedAt: time.Now(),
	}
	if err := h.store.UpdateDevice(&dev); err != nil {
		t.Fatalf("UpdateDevice: %v", err)
	}

	rec := httptest.NewRecorder()
	h.handleIndex(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("HandleIndex status = %d, want 200", rec.Code)
	}

	body := rec.Body.String()
	for _, expected := range []string{
		`>MAC Address <span class="sort-icon">↕</span></th>`,
		`>Vendor <span class="sort-icon">↕</span></th>`,
		`class="device-connection-strip"`,
		`class="ssid-badge"`,
		`📶 Iot`,
		`class="switch-badge"`,
		`switchy &middot; gi1/23`,
		`data-switch-name="switchy"`,
		`data-switch-host="10.0.0.2"`,
		`data-switch-port="gi1/23"`,
		`data-switch-vlan="3"`,
		`data-switch-link-state="up"`,
		`data-switch-link-speed="1000"`,
		`data-switch-duplex="full"`,
		`data-switch-poe-watts="8.2"`,
		`data-switch-updated-at=`,
		`id="sb-switch-card"`,
		`id="sb-switch-title"`,
		`id="sb-switch-name"`,
		`id="sb-switch-port"`,
		`id="sb-switch-vlan"`,
		`id="sb-switch-link"`,
		`id="sb-switch-poe-row"`,
		`id="sb-switch-poe"`,
		`id="sb-switch-updated"`,
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("expected body to contain %q", expected)
		}
	}
}

func TestHandler_MultipleNetworksScanningState(t *testing.T) {
	h, authn := newTestHandler(t, testPassword)
	h.cfg.Scanning.Networks = []string{"10.0.0.0/24", "10.5.5.0/24"}
	h.cfg.Scanning.OnlyConfiguredNetworks = true

	// Mark scan running and both networks as currently scanning
	h.store.SetScanRunning(true)
	h.store.SetNetworkScanning("10.0.0.0/24", true)
	h.store.SetNetworkScanning("10.5.5.0/24", true)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/scans", nil)
	token, ok := authn.Login("127.0.0.1:5000", testPassword)
	if !ok {
		t.Fatal("login failed")
	}
	req.AddCookie(&http.Cookie{Name: auth.SessionCookie, Value: token})

	h.handleScans(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("handleScans status = %d, want 200", rec.Code)
	}

	body := rec.Body.String()
	count := strings.Count(body, "sidebar-net-status scanning")
	if count != 2 {
		t.Fatalf("expected 2 'sidebar-net-status scanning' status indicators in HTML, got %d", count)
	}
}

func TestHandler_NetworkScanErrorState(t *testing.T) {
	h, authn := newTestHandler(t, testPassword)
	h.cfg.Scanning.Networks = []string{"10.5.5.0/24"}
	h.cfg.Scanning.OnlyConfiguredNetworks = true

	// Record a scan error on 10.5.5.0/24
	h.store.SetNetworkScanError("10.5.5.0/24", "SSH connection refused")

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/scans", nil)
	token, ok := authn.Login("127.0.0.1:5000", testPassword)
	if !ok {
		t.Fatal("login failed")
	}
	req.AddCookie(&http.Cookie{Name: auth.SessionCookie, Value: token})

	h.handleScans(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("handleScans status = %d, want 200", rec.Code)
	}

	body := rec.Body.String()
	if !strings.Contains(body, "sidebar-net-status failed") {
		t.Fatalf("expected 'sidebar-net-status failed' in HTML body, got:\n%s", body)
	}
	if !strings.Contains(body, "SSH connection refused") {
		t.Fatalf("expected error message 'SSH connection refused' in title/tooltip, got:\n%s", body)
	}
}

func TestHandler_ActiveScanningPrecedesScanError(t *testing.T) {
	h, authn := newTestHandler(t, testPassword)
	h.cfg.Scanning.Networks = []string{"10.5.5.0/24"}
	h.cfg.Scanning.OnlyConfiguredNetworks = true

	// Record both a previous scan error and active scanning
	h.store.SetNetworkScanError("10.5.5.0/24", "SSH connection refused")
	h.store.SetScanRunning(true)
	h.store.SetNetworkScanning("10.5.5.0/24", true)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/scans", nil)
	token, ok := authn.Login("127.0.0.1:5000", testPassword)
	if !ok {
		t.Fatal("login failed")
	}
	req.AddCookie(&http.Cookie{Name: auth.SessionCookie, Value: token})

	h.handleScans(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("handleScans status = %d, want 200", rec.Code)
	}

	body := rec.Body.String()
	if !strings.Contains(body, "sidebar-net-status scanning") {
		t.Fatalf("expected 'sidebar-net-status scanning' when actively scanning, got:\n%s", body)
	}
	if strings.Contains(body, "sidebar-net-status failed") {
		t.Fatalf("did not expect 'sidebar-net-status failed' while actively scanning")
	}
}

func TestHandler_NetworkDeepScanningState(t *testing.T) {
	h, authn := newTestHandler(t, testPassword)
	h.cfg.Scanning.Networks = []string{"10.5.5.0/24"}
	h.cfg.Scanning.OnlyConfiguredNetworks = true

	// Mark scan running and network as deep scanning
	h.store.SetScanRunning(true)
	h.store.SetNetworkDeepScanning("10.5.5.0/24", true)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/scans", nil)
	token, ok := authn.Login("127.0.0.1:5000", testPassword)
	if !ok {
		t.Fatal("login failed")
	}
	req.AddCookie(&http.Cookie{Name: auth.SessionCookie, Value: token})

	h.handleScans(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("handleScans status = %d, want 200", rec.Code)
	}

	body := rec.Body.String()
	if !strings.Contains(body, "Services...") {
		t.Fatalf("expected 'Services...' status indicator in HTML, got:\n%s", body)
	}
}

func TestIndexPageWANAttributionFiltering(t *testing.T) {
	h, _ := newTestHandler(t, "")
	h.cfg.OPNsense.Enable = true
	h.cfg.OPNsense.Networks = []string{"10.0.0.0/24"}

	devInside := types.Device{
		IP:            "10.0.0.50",
		MAC:           "aa:bb:cc:11:22:33",
		Hostname:      "inside-host",
		WanRxRateBps:  1500,
		WanTxRateBps:  500,
		WanRxBytes:    50000,
		TrafficSource: "opnsense",
		FirstSeen:     time.Now().Add(-1 * time.Hour),
		LastSeen:      time.Now(),
	}
	devOutside := types.Device{
		IP:            "192.168.1.50",
		MAC:           "aa:bb:cc:44:55:66",
		Hostname:      "outside-host",
		WanRxRateBps:  2500,
		WanTxRateBps:  800,
		WanRxBytes:    90000,
		TrafficSource: "opnsense",
		FirstSeen:     time.Now().Add(-1 * time.Hour),
		LastSeen:      time.Now(),
	}

	if err := h.store.UpdateDevice(&devInside); err != nil {
		t.Fatal(err)
	}
	if err := h.store.UpdateDevice(&devOutside); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)

	h.handleIndex(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("handleIndex status = %d, want 200", rec.Code)
	}

	body := rec.Body.String()

	// Inside device should retain its WAN rate and render the WAN badge
	if !strings.Contains(body, `data-wan-rx-rate-bps="1500"`) {
		t.Errorf("expected inside device to have data-wan-rx-rate-bps=1500")
	}
	if !strings.Contains(body, "traffic-badge-wan") {
		t.Errorf("expected traffic-badge-wan to be rendered for inside device")
	}

	// Outside device should have its WAN stats zeroed out
	if !strings.Contains(body, `data-mac="aa:bb:cc:44:55:66"`) {
		t.Fatalf("expected outside device row to exist")
	}
	if strings.Contains(body, `data-wan-rx-rate-bps="2500"`) {
		t.Errorf("outside device should NOT have data-wan-rx-rate-bps=2500")
	}
}

func TestIndexPageOpenWrtWANAttribution(t *testing.T) {
	h, _ := newTestHandler(t, "")
	h.cfg.OPNsense.Enable = false
	h.cfg.OpenWrt.Enable = true
	h.cfg.OpenWrt.TrafficMonitoring = true
	h.cfg.OpenWrt.Networks = []string{"10.5.5.0/24"}

	devInside := types.Device{
		IP:            "10.5.5.25",
		MAC:           "aa:bb:cc:55:66:77",
		Hostname:      "wrt-inside",
		WanRxRateBps:  3500,
		WanTxRateBps:  1200,
		WanRxBytes:    80000,
		TrafficSource: "openwrt",
		FirstSeen:     time.Now().Add(-1 * time.Hour),
		LastSeen:      time.Now(),
	}
	devOutside := types.Device{
		IP:            "192.168.1.50",
		MAC:           "aa:bb:cc:88:99:00",
		Hostname:      "wrt-outside",
		WanRxRateBps:  4500,
		WanTxRateBps:  1500,
		WanRxBytes:    120000,
		TrafficSource: "openwrt",
		FirstSeen:     time.Now().Add(-1 * time.Hour),
		LastSeen:      time.Now(),
	}

	if err := h.store.UpdateDevice(&devInside); err != nil {
		t.Fatal(err)
	}
	if err := h.store.UpdateDevice(&devOutside); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)

	h.handleIndex(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("handleIndex status = %d, want 200", rec.Code)
	}

	body := rec.Body.String()

	// Inside device should retain its WAN rate and render the [openwrt] WAN badge
	if !strings.Contains(body, `data-wan-rx-rate-bps="3500"`) {
		t.Errorf("expected inside device to have data-wan-rx-rate-bps=3500")
	}
	if !strings.Contains(body, "[openwrt]") {
		t.Errorf("expected [openwrt] badge to be rendered for inside device")
	}
	if !strings.Contains(body, "traffic-badge-wan") {
		t.Errorf("expected traffic-badge-wan to be rendered for inside device")
	}

	// Outside device should have its WAN stats zeroed out
	if !strings.Contains(body, `data-mac="aa:bb:cc:88:99:00"`) {
		t.Fatalf("expected outside device row to exist")
	}
	if strings.Contains(body, `data-wan-rx-rate-bps="4500"`) {
		t.Errorf("outside device should NOT have data-wan-rx-rate-bps=4500")
	}
}

func TestIndexPageOpenWrtSubnetReplacesStaleOpnsenseSource(t *testing.T) {
	h, _ := newTestHandler(t, "")
	h.cfg.OPNsense.Enable = true
	h.cfg.OPNsense.Networks = []string{"10.0.0.0/24"}
	h.cfg.OpenWrt.Enable = true
	h.cfg.OpenWrt.TrafficMonitoring = true
	h.cfg.OpenWrt.Networks = []string{"10.5.5.0/24"}

	// Stale device in store on OpenWrt network with opnsense traffic source
	devOpenWrt := types.Device{
		IP:            "10.5.5.50",
		MAC:           "aa:bb:cc:55:55:55",
		Hostname:      "openwrt-device",
		WanRxRateBps:  2000,
		WanTxRateBps:  1000,
		WanRxBytes:    50000,
		TrafficSource: "opnsense", // stale source
		FirstSeen:     time.Now().Add(-1 * time.Hour),
		LastSeen:      time.Now(),
	}

	if err := h.store.UpdateDevice(&devOpenWrt); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)

	h.handleIndex(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("handleIndex status = %d, want 200", rec.Code)
	}

	body := rec.Body.String()

	// Should be rendered as [openwrt], NOT [opnsense]
	if !strings.Contains(body, "[openwrt]") {
		t.Errorf("expected OpenWrt device to display [openwrt] badge")
	}
	if strings.Contains(body, "[opnsense]") {
		t.Errorf("OpenWrt device must NOT display [opnsense] badge")
	}
}

func TestScansPageRendersConfiguredNetworks(t *testing.T) {
	h, _ := newTestHandler(t, testPassword)
	rec := httptest.NewRecorder()
	h.handleScans(rec, httptest.NewRequest(http.MethodGet, "/scans", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("scans page status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "Configured Networks") {
		t.Error("scans page should contain Configured Networks heading")
	}
	if !strings.Contains(body, `class="network-list"`) {
		t.Error("scans page should contain network-list container")
	}
}

func TestDashboardFullWidthLayoutAndScanAllToolbar(t *testing.T) {
	h, _ := newTestHandler(t, testPassword)
	rec := httptest.NewRecorder()
	h.handleIndex(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("index page status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, `class="sidebar-networks"`) {
		t.Error("index page should no longer contain sidebar-networks")
	}
	if !strings.Contains(body, `btn-scan-all`) {
		t.Error("index page toolbar should contain btn-scan-all")
	}
	if !strings.Contains(body, `data-network="all"`) {
		t.Error("btn-scan-all should target all networks")
	}
}

func TestHandler_TemplateSSHNILDeviceDoesNotPanic(t *testing.T) {
	h, _ := newTestHandler(t, "")

	// Invoke template functions directly via an inline template execution with a nil *types.Device
	tmpl, err := h.templates.Clone()
	if err != nil {
		t.Fatalf("templates.Clone: %v", err)
	}
	tmpl, err = tmpl.New("nil_ssh_test").Parse(`has={{hasSSH .}} port={{sshPort .}}`)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	var out bytes.Buffer
	var nilDev *types.Device
	if err := tmpl.ExecuteTemplate(&out, "nil_ssh_test", nilDev); err != nil {
		t.Fatalf("ExecuteTemplate on nil device: %v", err)
	}
	if out.String() != "has=false port=0" {
		t.Fatalf("got %q, want %q", out.String(), "has=false port=0")
	}
}

func TestHandleIndex_DoesNotMutateDeviceIPsOrder(t *testing.T) {
	h, _ := newTestHandler(t, "")
	origIPs := []types.IPAttachment{
		{IP: "10.0.0.20", NetworkName: "net2"},
		{IP: "10.0.0.5", NetworkName: "net1"},
	}
	dev := types.Device{
		IP:        "10.0.0.20",
		MAC:       "aa:bb:cc:dd:ee:01",
		Hostname:  "multi-ip",
		IPs:       append([]types.IPAttachment(nil), origIPs...),
		FirstSeen: time.Now().Add(-time.Hour),
		LastSeen:  time.Now(),
	}
	if err := h.store.UpdateDevice(&dev); err != nil {
		t.Fatalf("UpdateDevice: %v", err)
	}

	// Verify cloning helper directly on a shared Device slice so even if store.GetDevices()
	// returns cached pointers, handleIndex's preparation does not mutate the caller's slice.
	shared := &types.Device{
		IP:  "10.0.0.20",
		MAC: "aa:bb:cc:dd:ee:02",
		IPs: []types.IPAttachment{
			{IP: "10.0.0.20"},
			{IP: "10.0.0.5"},
		},
	}
	cloned := cloneDeviceForView(shared)
	sortDeviceIPs(cloned)

	if shared.IPs[0].IP != "10.0.0.20" || shared.IPs[1].IP != "10.0.0.5" {
		t.Fatalf("shared.IPs was mutated in place: %+v", shared.IPs)
	}
	if cloned.IPs[0].IP != "10.0.0.5" || cloned.IPs[1].IP != "10.0.0.20" {
		t.Fatalf("cloned.IPs was not sorted ascending: %+v", cloned.IPs)
	}
}

func TestDashboardRendersScanStatusFooter(t *testing.T) {
	h, _ := newTestHandler(t, testPassword)
	rec := httptest.NewRecorder()
	h.handleIndex(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("index page status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `id="scan-status-footer"`) {
		t.Error("expected dashboard to contain scan-status-footer")
	}
	if !strings.Contains(body, `id="scan-footer-ticker"`) {
		t.Error("expected dashboard to contain scan-footer-ticker")
	}
	if !strings.Contains(body, `class="scan-footer-btn"`) {
		t.Error("expected dashboard footer to contain scan-footer-btn refresh button")
	}
	if !strings.Contains(body, `id="scan-status-detail"`) {
		t.Error("expected dashboard to always contain scan-status-detail span")
	}
}

func TestDashboardRendersPerNetworkScanButtonsInFooter(t *testing.T) {
	h, _ := newTestHandler(t, testPassword)
	rec := httptest.NewRecorder()
	h.handleIndex(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("index page status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `class="btn-ticker-scan"`) {
		t.Error("expected dashboard footer to render btn-ticker-scan for networks")
	}
}

func TestDashboardRendersMultiNetworkAndMultiIPDeviceRow(t *testing.T) {
	h, _ := newTestHandler(t, testPassword)
	dev := types.Device{
		IP:          "10.0.0.10",
		MAC:         "aa:bb:cc:dd:ee:99",
		Hostname:    "multi-host",
		NetworkName: "Home LAN",
		IPs: []types.IPAttachment{
			{IP: "10.0.0.10", NetworkName: "Home LAN"},
			{IP: "10.0.0.20", NetworkName: "Home LAN"},
			{IP: "100.64.1.5", NetworkName: "Tailscale"},
		},
	}
	if _, _, err := h.store.MergeDevices([]types.Device{dev}); err != nil {
		t.Fatalf("failed to seed device: %v", err)
	}

	rec := httptest.NewRecorder()
	h.handleIndex(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("index page status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `class="multi-ip-cell"`) {
		t.Error("expected dashboard to render multi-ip-cell for device with multiple IPs")
	}
	if !strings.Contains(body, `class="multi-network-cell"`) {
		t.Error("expected dashboard to render multi-network-cell for device with multiple networks")
	}
	if !strings.Contains(body, `10.0.0.20`) || !strings.Contains(body, `100.64.1.5`) {
		t.Error("expected dashboard to render both attached secondary IPs in table")
	}
	if !strings.Contains(body, `data-networks="home lan,home lan,tailscale"`) {
		t.Errorf("expected data-networks attribute for filter matching")
	}
	rawIPs := extractSingleQuotedAttr(t, body, "data-ips-json")
	var parsedIPs []types.IPAttachment
	if err := json.Unmarshal([]byte(rawIPs), &parsedIPs); err != nil {
		t.Fatalf("data-ips-json invalid JSON (%v): %s", err, rawIPs)
	}
	wantIPs := []struct {
		ip  string
		net string
	}{
		{"10.0.0.10", "Home LAN"},
		{"10.0.0.20", "Home LAN"},
		{"100.64.1.5", "Tailscale"},
	}
	if len(parsedIPs) != len(wantIPs) {
		t.Fatalf("decoded data-ips-json len = %d, want %d: %s", len(parsedIPs), len(wantIPs), rawIPs)
	}
	for i, w := range wantIPs {
		if parsedIPs[i].IP != w.ip || parsedIPs[i].NetworkName != w.net {
			t.Errorf("data-ips-json[%d] = (%q, %q), want (%q, %q)", i, parsedIPs[i].IP, parsedIPs[i].NetworkName, w.ip, w.net)
		}
	}
	if !strings.Contains(body, `class="network-badge net-blue"`) {
		t.Errorf("expected Home LAN badge to have net-blue class")
	}
	if !strings.Contains(body, `class="network-badge net-cyan"`) {
		t.Errorf("expected Tailscale badge to have net-cyan class")
	}
}

func TestDashboardSuppressesDuplicateStandaloneRowsForAttachedVIPs(t *testing.T) {
	h, _ := newTestHandler(t, testPassword)

	// Unified router device at 10.0.4.1 with attached VIP 10.0.0.1
	devRouter := types.Device{
		IP:          "10.0.4.1",
		MAC:         "aa:bb:cc:dd:ee:01",
		Hostname:    "router-gateway",
		NetworkName: "VLAN 4",
		IPs: []types.IPAttachment{
			{IP: "10.0.4.1", NetworkName: "VLAN 4"},
			{IP: "10.0.0.1", NetworkName: "Home LAN"},
		},
	}
	if _, _, err := h.store.MergeDevices([]types.Device{devRouter}); err != nil {
		t.Fatalf("failed to seed router: %v", err)
	}

	// Suppose a standalone device entry for 10.0.0.1 existed in storage
	devStandalone := types.Device{
		IP:          "10.0.0.1",
		Hostname:    "old-standalone",
		NetworkName: "Home LAN",
	}
	if err := h.store.UpdateDevice(&devStandalone); err != nil {
		t.Fatalf("failed to seed standalone: %v", err)
	}

	rec := httptest.NewRecorder()
	h.handleIndex(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("index page status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()

	// The unified router row should be present
	if !strings.Contains(body, `data-ip="10.0.4.1"`) {
		t.Error("expected unified router row data-ip='10.0.4.1' to be present")
	}

	// A standalone row for 10.0.0.1 must NOT be rendered as a separate device row
	if strings.Contains(body, `data-ip="10.0.0.1"`) {
		t.Error("expected standalone row data-ip='10.0.0.1' to be suppressed since it is attached to 10.0.4.1")
	}
}

func TestDashboardDefaultSortUsesLowestAttachedIP(t *testing.T) {
	h, _ := newTestHandler(t, testPassword)

	// Device 1: primary 10.0.4.1, but has VIP 10.0.0.1
	devVIP := types.Device{
		IP:          "10.0.4.1",
		MAC:         "aa:bb:cc:dd:ee:01",
		Hostname:    "router-gateway",
		NetworkName: "VLAN 4",
		IPs: []types.IPAttachment{
			{IP: "10.0.4.1", NetworkName: "VLAN 4"},
			{IP: "10.0.0.1", NetworkName: "Home LAN"},
		},
	}
	// Device 2: 10.0.0.15
	devOther := types.Device{
		IP:          "10.0.0.15",
		MAC:         "aa:bb:cc:dd:ee:15",
		Hostname:    "other-server",
		NetworkName: "Home LAN",
	}

	if _, _, err := h.store.MergeDevices([]types.Device{devVIP, devOther}); err != nil {
		t.Fatalf("failed to seed devices: %v", err)
	}

	rec := httptest.NewRecorder()
	h.handleIndex(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("index page status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()

	idxVIP := strings.Index(body, `data-ip="10.0.4.1"`)
	idxOther := strings.Index(body, `data-ip="10.0.0.15"`)
	if idxVIP == -1 || idxOther == -1 {
		t.Fatalf("expected both devices in dashboard, got idxVIP=%d, idxOther=%d", idxVIP, idxOther)
	}
	if idxVIP > idxOther {
		t.Errorf("expected router (with lowest VIP 10.0.0.1) to sort before 10.0.0.15, got idxVIP=%d > idxOther=%d", idxVIP, idxOther)
	}
}

func TestDashboardActionsCellSpansTwoRowsAndCentered(t *testing.T) {
	h, _ := newTestHandler(t, testPassword)

	dev := types.Device{
		IP:          "192.168.1.50",
		MAC:         "aa:bb:cc:dd:ee:50",
		Hostname:    "test-server",
		NetworkName: "Home LAN",
	}
	if _, _, err := h.store.MergeDevices([]types.Device{dev}); err != nil {
		t.Fatalf("failed to seed device: %v", err)
	}

	rec := httptest.NewRecorder()
	h.handleIndex(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("index page status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()

	// Actions cell must span 2 rows so buttons are vertically centered across the item
	if !strings.Contains(body, `class="col-actions actions-cell" data-label="Actions" rowspan="2"`) {
		t.Error("expected actions cell to have rowspan='2' to center buttons across both item rows")
	}
}

func extractSingleQuotedAttr(t *testing.T, body, attrName string) string {
	t.Helper()
	re := regexp.MustCompile(regexp.QuoteMeta(attrName) + `='([^']*)'`)
	m := re.FindStringSubmatch(body)
	if len(m) != 2 {
		t.Fatalf("attribute %s='...' not found in rendered HTML", attrName)
	}
	return html.UnescapeString(m[1])
}

func TestIndexPageEscapesJSONDataAttributes(t *testing.T) {
	h, _ := newTestHandler(t, "")
	evilNet := `IoT "Lab" \ 'test' </script><script>alert(1)</script>`
	evilService := `http "admin" \ 'x'`
	evilVersion := `1.0 "dev" \ 'quoted' <script>alert(2)</script>`

	dev := types.Device{
		IP:          "192.168.1.77",
		MAC:         "aa:bb:cc:dd:ee:77",
		Hostname:    "xss-test-host",
		NetworkName: evilNet,
		IPs: []types.IPAttachment{
			{IP: "192.168.1.77", NetworkName: evilNet},
			{IP: "10.0.0.77", NetworkName: `Secondary \ "net"`},
		},
		OpenServices: []types.OpenService{
			{Port: 8080, Name: evilService, Version: evilVersion},
		},
		FirstSeen: time.Now().Add(-time.Hour),
		LastSeen:  time.Now(),
	}
	if err := h.store.UpdateDevice(&dev); err != nil {
		t.Fatalf("UpdateDevice: %v", err)
	}
	if err := h.store.UpdateOpenPorts(dev.IP, []int{8080}, dev.OpenServices); err != nil {
		t.Fatalf("UpdateOpenPorts: %v", err)
	}

	rec := httptest.NewRecorder()
	h.handleIndex(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("handleIndex status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()

	if strings.Contains(body, "<script>alert(") {
		t.Fatal("rendered HTML contains unescaped <script>alert( payload")
	}

	rawIPs := extractSingleQuotedAttr(t, body, "data-ips-json")
	var parsedIPs []types.IPAttachment
	if err := json.Unmarshal([]byte(rawIPs), &parsedIPs); err != nil {
		t.Fatalf("data-ips-json is invalid JSON (%v): %s", err, rawIPs)
	}
	if len(parsedIPs) != 2 || parsedIPs[1].NetworkName != evilNet {
		t.Fatalf("decoded data-ips-json = %+v, want parsedIPs[1].NetworkName %q", parsedIPs, evilNet)
	}

	rawServices := extractSingleQuotedAttr(t, body, "data-open-services")
	var parsedServices []types.OpenService
	if err := json.Unmarshal([]byte(rawServices), &parsedServices); err != nil {
		t.Fatalf("data-open-services is invalid JSON (%v): %s", err, rawServices)
	}
	if len(parsedServices) != 1 || parsedServices[0].Name != evilService || parsedServices[0].Version != evilVersion {
		t.Fatalf("decoded data-open-services = %+v", parsedServices)
	}
}

func TestTemplatesAvoidInlineHandlerInterpolation(t *testing.T) {
	h, _ := newTestHandler(t, testPassword)
	h.cfg.Scanning.Networks = []string{"10.0.0.0/24"}
	h.cfg.Scanning.OnlyConfiguredNetworks = true
	h.cfg.Scanning.NetworkNames = map[string]string{"10.0.0.0/24": `Home's "LAN"`}

	dev := types.Device{
		IP:           "10.0.0.42",
		MAC:          "aa:bb:cc:dd:ee:42",
		Hostname:     "test-host",
		RxRateBps:    100,
		WanRxRateBps: 200,
		FirstSeen:    time.Now(),
		LastSeen:     time.Now(),
	}
	if err := h.store.UpdateDevice(&dev); err != nil {
		t.Fatalf("UpdateDevice: %v", err)
	}

	rec := httptest.NewRecorder()
	h.handleIndex(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	indexBody := rec.Body.String()

	for _, forbidden := range []string{
		`toggleNotifyOnSeenMain('`,
		`deleteDevice('10.0.0.42'`,
		`openTrafficModal('`,
		`toggleNetworkDropdownFilter('home`,
	} {
		if strings.Contains(indexBody, forbidden) {
			t.Errorf("index.html should not interpolate values into inline handlers (found %q)", forbidden)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/settings", nil)
	token, ok := newTestLoginToken(t, h.auth)
	if !ok {
		t.Fatal("login failed")
	}
	req.AddCookie(&http.Cookie{Name: auth.SessionCookie, Value: token})
	recSettings := httptest.NewRecorder()
	h.handleSettings(recSettings, req)
	settingsBody := recSettings.Body.String()

	for _, forbidden := range []string{
		`saveNotification('`,
		`testNotification('`,
		`onclick="deleteToken(`,
	} {
		if strings.Contains(settingsBody, forbidden) {
			t.Errorf("settings.html should not interpolate values into inline handlers (found %q)", forbidden)
		}
	}
}

func newTestLoginToken(t *testing.T, authn *auth.Authenticator) (string, bool) {
	t.Helper()
	return authn.Login("127.0.0.1:5000", testPassword)
}

func TestWebHandlerServeHTTPRoutes(t *testing.T) {
	h, _ := newTestHandler(t, testPassword)

	cases := []struct {
		path        string
		wantCode    int
		wantContent string
		wantBodySub string
	}{
		{"/static/style.css", http.StatusOK, "text/css", ":root"},
		{"/", http.StatusOK, "text/html", "LAN Orangutan"},
		{"/index.html", http.StatusOK, "text/html", "LAN Orangutan"},
		{"/scans", http.StatusOK, "text/html", "Scans - LAN Orangutan"},
		{"/scans.html", http.StatusOK, "text/html", "Scans - LAN Orangutan"},
		{"/settings", http.StatusOK, "text/html", "Settings"},
		{"/settings.html", http.StatusOK, "text/html", "Settings"},
		{"/nonexistent-route", http.StatusNotFound, "", "404 page not found"},
	}

	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))
			if rec.Code != tc.wantCode {
				t.Fatalf("GET %s status = %d, want %d", tc.path, rec.Code, tc.wantCode)
			}
			if tc.wantContent != "" {
				if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, tc.wantContent) {
					t.Errorf("GET %s Content-Type = %q, want substring %q", tc.path, ct, tc.wantContent)
				}
			}
			if tc.wantBodySub != "" && !strings.Contains(rec.Body.String(), tc.wantBodySub) {
				t.Errorf("GET %s body missing %q", tc.path, tc.wantBodySub)
			}
		})
	}
}

func TestTemplatesIncludeVersionedCSSAndSidebarStructure(t *testing.T) {
	h, _ := newTestHandler(t, testPassword)

	// Index page should have sidebar-header-text, #sidebar-reopen-tab, and valid list structure
	rec := httptest.NewRecorder()
	h.handleIndex(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("index status = %d, want 200", rec.Code)
	}
	indexBody := rec.Body.String()
	if !strings.Contains(indexBody, `class="sidebar-header-text"`) {
		t.Error("index.html missing sidebar-header-text class on sidebar title wrapper")
	}
	if !strings.Contains(indexBody, `id="sidebar-reopen-tab"`) {
		t.Error("index.html missing #sidebar-reopen-tab re-open button")
	}
	if strings.Contains(indexBody, "<ul class=\"sidebar-spec-list\">") {
		ulStart := strings.Index(indexBody, `id="sb-hardware-card"`)
		if ulStart > 0 {
			hwSection := indexBody[ulStart:]
			ulEnd := strings.Index(hwSection, "</ul>")
			btnIdx := strings.Index(hwSection, `id="sb-services-btn"`)
			if ulEnd > 0 && btnIdx > 0 && btnIdx < ulEnd {
				t.Error("index.html must not place #sb-services-btn directly inside <ul>")
			}
		}
	}

	// Scans, Settings, and Login pages must cache-bust /static/style.css?v=...
	wantCSS := `/static/style.css?v=` + h.version
	for _, route := range []string{"/scans", "/settings"} {
		r := httptest.NewRecorder()
		h.ServeHTTP(r, httptest.NewRequest(http.MethodGet, route, nil))
		if r.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", route, r.Code)
		}
		if !strings.Contains(r.Body.String(), wantCSS) {
			t.Errorf("GET %s missing versioned CSS link %q", route, wantCSS)
		}
	}

	loginRec := httptest.NewRecorder()
	h.HandleLogin(loginRec, httptest.NewRequest(http.MethodGet, auth.LoginPath, nil))
	if loginRec.Code != http.StatusOK {
		t.Fatalf("HandleLogin status = %d, want 200", loginRec.Code)
	}
	if !strings.Contains(loginRec.Body.String(), wantCSS) {
		t.Errorf("login.html missing versioned CSS link %q", wantCSS)
	}

	// Setup page (fresh instance without password) must also cache-bust /static/style.css?v=...
	setupH, _ := newTestHandler(t, "")
	sr := httptest.NewRecorder()
	setupH.renderSetup(sr, "", http.StatusOK)
	if !strings.Contains(sr.Body.String(), `/static/style.css?v=`+setupH.version) {
		t.Errorf("setup.html missing versioned CSS link")
	}
}

func TestIndexTemplateScanPolicyAndBadges(t *testing.T) {
	h, _ := newTestHandler(t, "")

	devNormal := types.Device{
		IP:        "192.168.1.10",
		MAC:       "aa:bb:cc:00:00:10",
		Hostname:  "normal-box",
		ScanMode:  types.ScanModeNormal,
		FirstSeen: time.Now().Add(-time.Hour),
		LastSeen:  time.Now(),
	}
	devSkipDeep := types.Device{
		IP:        "192.168.1.11",
		MAC:       "aa:bb:cc:00:00:11",
		Hostname:  "skip-deep-box",
		ScanMode:  types.ScanModeSkipDeep,
		FirstSeen: time.Now().Add(-time.Hour),
		LastSeen:  time.Now(),
	}
	devSkipAll := types.Device{
		IP:        "192.168.1.12",
		MAC:       "aa:bb:cc:00:00:12",
		Hostname:  "skip-all-box",
		ScanMode:  types.ScanModeSkipAll,
		FirstSeen: time.Now().Add(-time.Hour),
		LastSeen:  time.Now(),
	}
	devSkipQuick := types.Device{
		IP:        "192.168.1.13",
		MAC:       "aa:bb:cc:00:00:13",
		Hostname:  "skip-quick-box",
		ScanMode:  types.ScanModeSkipQuick,
		FirstSeen: time.Now().Add(-time.Hour),
		LastSeen:  time.Now(),
	}

	for _, d := range []*types.Device{&devNormal, &devSkipDeep, &devSkipAll, &devSkipQuick} {
		if err := h.store.UpdateDevice(d); err != nil {
			t.Fatalf("UpdateDevice: %v", err)
		}
	}

	rec := httptest.NewRecorder()
	h.handleIndex(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("HandleIndex status = %d, want 200", rec.Code)
	}

	body := rec.Body.String()

	// 1. Controls in modal and sidebar
	for _, expected := range []string{
		`<select id="edit-scan-mode" name="scan_mode"`,
		`<select id="sb-edit-scan-mode" name="scan_mode"`,
		`id="sb-scan-mode"`,
		`id="sb-deep-rescan-btn"`,
		`overrides deep scan exclusion`,
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("expected index page to contain %q", expected)
		}
	}

	// 2. Data attributes on device rows
	for _, expected := range []string{
		`data-scan-mode="skip_deep"`,
		`data-scan-mode="skip_all"`,
		`data-scan-mode="skip_quick"`,
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("expected index page to contain device data attribute %q", expected)
		}
	}

	// 3. Exclusion badges
	for _, expected := range []string{
		"badge-scan-skip-deep",
		"No Deep Scan",
		"badge-scan-excluded",
		"Excluded",
		"badge-scan-skip-quick",
		"No Quick Scan",
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("expected index page to contain badge markup %q", expected)
		}
	}
}

func TestSettingsTemplateScanExclusions(t *testing.T) {
	h, _ := newTestHandler(t, "")
	rec := httptest.NewRecorder()
	h.handleSettings(rec, httptest.NewRequest(http.MethodGet, "/settings", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("handleSettings status = %d, want 200", rec.Code)
	}

	body := rec.Body.String()

	expectedSubstrings := []string{
		"Scan Exclusions",
		"Configure IPv4 or MAC addresses to skip during routine network sweeps and deep scans.",
		`id="scan-exclusions-table"`,
		`id="scan-exclusions-table-body"`,
		`id="new-exclusion-target"`,
		`id="scan-exclusion-suggestions"`,
		`id="new-exclusion-mode"`,
		`id="new-exclusion-notes"`,
		"+ Add Exclusion",
		"skip_deep",
		"Skip Deep Scan",
		"skip_quick",
		"Skip Quick Scan",
		"skip_all",
		"Exclude from All Scans",
		"Target (IP/MAC)",
		"Resolved Device / MAC",
		"Exclusion Scope",
		"Notes",
		"Created",
		"Actions",
	}

	for _, expected := range expectedSubstrings {
		if !strings.Contains(body, expected) {
			t.Errorf("expected settings page to contain %q", expected)
		}
	}
}

func TestNetworkColorKeyAlignment(t *testing.T) {
	if got := networkColorKey("guestwifi"); got != "purple" {
		t.Errorf("networkColorKey(guestwifi) = %q, want purple", got)
	}
	if got := networkColorKey("semiprivate"); got != "emerald" {
		t.Errorf("networkColorKey(semiprivate) = %q, want emerald", got)
	}
}
