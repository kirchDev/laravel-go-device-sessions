package devicesessions

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/netip"
	"strings"
)

// DeviceNameResolver builds a readable default name for a new device from
// its user agent, such as "Chrome on Windows".
type DeviceNameResolver interface {
	Resolve(userAgent string) string
}

// OSFamilyDetector classifies the operating system family of a user agent.
type OSFamilyDetector interface {
	Detect(userAgent string) OSFamily
}

// IPMasker reduces an IP address to the form the package stores, or returns
// "" when it can't parse it. A masker that returns its input unchanged turns
// masking off.
type IPMasker interface {
	Mask(ip string) string
}

// DeviceCookieFactory builds the cookie that binds a browser to the device
// row with the given ID.
type DeviceCookieFactory interface {
	Make(deviceID string) *http.Cookie
}

// RememberTokenHasher hashes a remember token for storage and lookup. It must
// be deterministic, so a token a browser presents finds its stored hash.
type RememberTokenHasher interface {
	Hash(token string) string
}

var platformNames = map[OSFamily]string{
	OSAndroid: "Android",
	OSIOS:     "iOS",
	OSLinux:   "Linux",
	OSMacOS:   "macOS",
	OSWindows: "Windows",
}

// DefaultDeviceNames names a device after its browser and platform.
type DefaultDeviceNames struct{}

// Resolve returns "<browser> on <platform>", or "Unknown device" for an empty
// user agent.
func (DefaultDeviceNames) Resolve(userAgent string) string {
	agent := strings.ToLower(userAgent)
	if strings.TrimSpace(agent) == "" {
		return "Unknown device"
	}

	browser := "Browser"
	switch {
	// Edge and Chrome both send Safari's token, and Edge sends Chrome's, so
	// the most specific token decides.
	case strings.Contains(agent, "edg/"):
		browser = "Edge"
	case strings.Contains(agent, "chrome/"):
		browser = "Chrome"
	case strings.Contains(agent, "firefox/"):
		browser = "Firefox"
	case strings.Contains(agent, "safari/"):
		browser = "Safari"
	}

	// The platform follows the operating system family, so a device's name
	// and its family agree: an iPhone's user agent also says "like Mac OS
	// X", and checking for macOS first would name it a Mac.
	platform, ok := platformNames[OSFamilyFromUserAgent(userAgent)]
	if !ok {
		platform = "Unknown OS"
	}

	return browser + " on " + platform
}

// DefaultOSFamilies detects the family with [OSFamilyFromUserAgent].
type DefaultOSFamilies struct{}

// Detect returns the user agent's family.
func (DefaultOSFamilies) Detect(userAgent string) OSFamily {
	return OSFamilyFromUserAgent(userAgent)
}

// DefaultIPMasker truncates an IPv4 address to its /24 network, the common
// anonymisation for analytics, and an IPv6 address to its /48. A /64 is
// usually a single subscriber, so it would identify a household rather than a
// network.
type DefaultIPMasker struct{}

// Mask returns the masked address, or "" for an empty or unparsable one.
func (DefaultIPMasker) Mask(ip string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return ""
	}
	addr = addr.WithZone("")

	bits := 48
	if addr.Is4() || addr.Is4In6() {
		addr, bits = addr.Unmap(), 24
	}
	prefix, err := addr.Prefix(bits)
	if err != nil {
		return ""
	}

	return prefix.Addr().String()
}

// CookieBuilder builds the device cookie from the package's [Cookie]
// settings.
type CookieBuilder struct {
	Cookie Cookie
}

// Make returns the cookie holding deviceID. Attributes left at their zero
// value, such as the domain, follow the session cookie's.
func (b CookieBuilder) Make(deviceID string) *http.Cookie {
	return &http.Cookie{
		Name:     b.Cookie.Name,
		Value:    deviceID,
		Path:     b.Cookie.Path,
		MaxAge:   max(int(b.Cookie.Lifetime.Seconds()), 1),
		SameSite: b.Cookie.SameSite,
		Secure:   b.Cookie.Secure,
		HttpOnly: b.Cookie.HTTPOnly,
	}
}

// SHA256TokenHasher hashes a token with SHA-256, as hex. A remember token is
// long and random, so a fast hash is enough, and unlike a salted password
// hash it lets the database find the row by its hash.
type SHA256TokenHasher struct{}

// Hash returns the token's SHA-256 hash in hex.
func (SHA256TokenHasher) Hash(token string) string {
	sum := sha256.Sum256([]byte(token))

	return hex.EncodeToString(sum[:])
}
