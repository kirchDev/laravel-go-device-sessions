package devicesessions_test

import (
	"net/http"
	"testing"
	"time"

	devicesessions "github.com/kirchDev/laravel-go-device-sessions"
)

func TestTheIPMaskerKeepsOnlyTheNetwork(t *testing.T) {
	for ip, want := range map[string]string{
		"203.0.113.55":             "203.0.113.0",
		" 198.51.100.200 ":         "198.51.100.0",
		"::ffff:203.0.113.55":      "203.0.113.0",
		"2001:db8:abcd:12:3456::1": "2001:db8:abcd::",
		"fe80::1%eth0":             "fe80::",
		"":                         "",
		"not-an-ip":                "",
		"203.0.113.300":            "",
	} {
		if got := (devicesessions.DefaultIPMasker{}).Mask(ip); got != want {
			t.Errorf("Mask(%q) = %q, want %q", ip, got, want)
		}
	}
}

func TestDeviceNamesCoverEveryBrowserAndPlatform(t *testing.T) {
	for userAgent, want := range map[string]string{
		"": "Unknown device",
		"Mozilla/5.0 (Windows NT 10.0) Edg/120.0":                           "Edge on Windows",
		"Mozilla/5.0 (Windows NT 10.0) Chrome/120.0 Edg/120.0":              "Edge on Windows",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) Chrome/120.0":         "Chrome on macOS",
		"Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0":                     "Firefox on Linux",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Safari/604": "Safari on iOS",
		"Mozilla/5.0 (Linux; Android 14) Chrome/120.0 Mobile":               "Chrome on Android",
		"Mozilla/5.0 (iPad; CPU OS 17_0) Safari/604":                        "Safari on iOS",
		"curl/8.4.0": "Browser on Unknown OS",
	} {
		if got := (devicesessions.DefaultDeviceNames{}).Resolve(userAgent); got != want {
			t.Errorf("Resolve(%q) = %q, want %q", userAgent, got, want)
		}
	}
}

func TestTheOSFamilyComesFromTheUserAgent(t *testing.T) {
	for userAgent, want := range map[string]devicesessions.OSFamily{
		"Mozilla/5.0 (Linux; Android 14)":              devicesessions.OSAndroid,
		"Mozilla/5.0 (iPhone; CPU iPhone OS 17_0)":     devicesessions.OSIOS,
		"Mozilla/5.0 (iPad; CPU OS 17_0)":              devicesessions.OSIOS,
		"Mozilla/5.0 (Windows NT 10.0)":                devicesessions.OSWindows,
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0)": devicesessions.OSMacOS,
		"Mozilla/5.0 (X11; Linux x86_64)":              devicesessions.OSLinux,
		"curl/8.4.0":                                   devicesessions.OSUnknown,
		"":                                             devicesessions.OSUnknown,
	} {
		if got := devicesessions.OSFamilyFromUserAgent(userAgent); got != want {
			t.Errorf("OSFamilyFromUserAgent(%q) = %q, want %q", userAgent, got, want)
		}
		if got := (devicesessions.DefaultOSFamilies{}).Detect(userAgent); got != want {
			t.Errorf("Detect(%q) = %q, want %q", userAgent, got, want)
		}
	}
}

func TestTheCookieBuilderUsesTheCookieSettings(t *testing.T) {
	builder := devicesessions.CookieBuilder{Cookie: devicesessions.Cookie{
		Name: "browser", Lifetime: 2 * time.Hour, Path: "/app", SameSite: http.SameSiteStrictMode, Secure: true, HTTPOnly: true,
	}}

	c := builder.Make("42")

	if c.Name != "browser" || c.Value != "42" || c.Path != "/app" || c.MaxAge != 7200 || c.SameSite != http.SameSiteStrictMode || !c.Secure || !c.HttpOnly {
		t.Errorf("cookie = %+v", c)
	}
}

func TestAnInsecureCookieSettingLeavesSecureToTheSession(t *testing.T) {
	c := devicesessions.CookieBuilder{Cookie: devicesessions.Cookie{Name: "device", Lifetime: time.Second / 2}}.Make("1")

	if c.Secure || c.MaxAge != 1 {
		t.Errorf("cookie = %+v, want Secure left unset and a lifetime of at least a second", c)
	}
}

func TestTheTokenHasherIsSHA256(t *testing.T) {
	const want = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	if got := (devicesessions.SHA256TokenHasher{}).Hash("test"); got != want {
		t.Errorf("Hash = %q, want %q", got, want)
	}
}

func TestDeviceErrorsAnswerTheirStatus(t *testing.T) {
	if got := (devicesessions.DeviceNotFound{ID: "7"}).StatusCode(); got != http.StatusNotFound {
		t.Errorf("DeviceNotFound = %d", got)
	}
	if got := (devicesessions.NotBound{Operation: "x"}).StatusCode(); got != http.StatusInternalServerError {
		t.Errorf("NotBound = %d", got)
	}
}

func TestARevokedDeviceReportsIt(t *testing.T) {
	now := time.Now()
	if (devicesessions.Device{}).Revoked() || !(devicesessions.Device{RevokedAt: &now}).Revoked() {
		t.Error("Revoked doesn't follow RevokedAt")
	}
}

func TestCurrentDeviceIDIsEmptyOutsideARequest(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")

	if id := devicesessions.CurrentDeviceID(client.Context()); id != "" {
		t.Errorf("CurrentDeviceID = %q, want empty", id)
	}
	if d, err := devicesessions.From(client.Context()).CurrentDevice(client.Context(), idOf(user)); err != nil || d != nil {
		t.Errorf("CurrentDevice = %+v, %v, want nil", d, err)
	}
}
