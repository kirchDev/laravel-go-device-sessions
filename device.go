package devicesessions

import (
	"strings"
	"time"
)

// DeviceType is the kind of client a device row stands for.
type DeviceType string

// TypeWeb is a browser, bound through the device cookie. It is the only type
// the package creates and the only one its lookups match.
const TypeWeb DeviceType = "web"

// OSFamily is the operating system family of a device, detected from its user
// agent. Presenting it, such as with an icon, is left to the application.
type OSFamily string

const (
	OSAndroid OSFamily = "android"
	OSIOS     OSFamily = "ios"
	OSLinux   OSFamily = "linux"
	OSMacOS   OSFamily = "macos"
	OSUnknown OSFamily = "unknown"
	OSWindows OSFamily = "windows"
)

// OSFamilyFromUserAgent classifies a user agent's operating system family on a
// best-effort basis. An empty user agent is [OSUnknown].
func OSFamilyFromUserAgent(userAgent string) OSFamily {
	agent := strings.ToLower(userAgent)
	switch {
	case strings.TrimSpace(agent) == "":
		return OSUnknown
	case strings.Contains(agent, "android"):
		return OSAndroid
	case strings.Contains(agent, "iphone"), strings.Contains(agent, "ipad"), strings.Contains(agent, "ios"):
		return OSIOS
	case strings.Contains(agent, "windows"):
		return OSWindows
	case strings.Contains(agent, "mac os"), strings.Contains(agent, "macintosh"):
		return OSMacOS
	case strings.Contains(agent, "linux"):
		return OSLinux
	default:
		return OSUnknown
	}
}

// Device is one browser a user signed in with: a row of the devices table.
//
// The JSON encoding leaves out the user agent, which is personal data an
// application may show its owner but shouldn't hand to every client.
type Device struct {
	// ID is the row's key as text, whatever the key type.
	ID string `json:"id"`
	// UserID is the owning user's ID as text, read from the configured
	// foreign key column.
	UserID   string     `json:"user_id"`
	Type     DeviceType `json:"type"`
	OSFamily *OSFamily  `json:"os_family"`
	// Name is a readable label such as "Chrome on Windows", set when the row
	// is created and renamable by its user afterwards.
	Name      string  `json:"name"`
	UserAgent *string `json:"-"`
	// IPAddress is the address after the [IPMasker] ran, or nil.
	IPAddress *string `json:"ip_address"`
	// LastUsedAt moves with LastSeenAt and on every remember-me login.
	LastUsedAt *time.Time `json:"last_used_at"`
	// LastSeenAt moves on the throttled touch of [Track].
	LastSeenAt *time.Time `json:"last_seen_at"`
	// RevokedAt is set once the device is revoked. A revoked device stays
	// until device-sessions:prune deletes it.
	RevokedAt *time.Time `json:"revoked_at"`
	CreatedAt *time.Time `json:"created_at"`
	UpdatedAt *time.Time `json:"updated_at"`
}

// Revoked reports whether the device was revoked.
func (d Device) Revoked() bool {
	return d.RevokedAt != nil
}

// RememberToken is a remember-me token bound to a device: a row of the
// remember-tokens table. Only the token's hash is stored.
type RememberToken struct {
	ID         string     `json:"id"`
	DeviceID   string     `json:"user_device_id" db:"user_device_id"`
	TokenHash  string     `json:"-"`
	ExpiresAt  *time.Time `json:"expires_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	RevokedAt  *time.Time `json:"revoked_at"`
	CreatedAt  *time.Time `json:"created_at"`
	UpdatedAt  *time.Time `json:"updated_at"`
}
