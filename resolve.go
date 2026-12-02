package devicesessions

import (
	"context"
	"strconv"
	"strings"

	"go.laravel.com/date"
	"go.laravel.com/db"
)

// Visit is what the package knows about the browser behind a request when it
// resolves its device.
type Visit struct {
	// DeviceID is the device cookie's value, or "" when the browser sent
	// none.
	DeviceID string
	// UserAgent is the User-Agent header.
	UserAgent string
	// IP is the client's address, as the request's trusted proxies report it.
	IP string
	// SessionID is the session's ID, or "" on a request without a session.
	SessionID string
}

// DeviceResolver finds the device of a visit, or creates one, and stores the
// visit's current user agent, operating system family and masked IP on it.
type DeviceResolver interface {
	ResolveOrCreate(ctx context.Context, userID string, visit Visit) (Device, error)
}

// DefaultResolver resolves a visit's device in three steps:
//
//  1. the device cookie names an active web device of the user,
//  2. else the device that the same session resolved within
//     Cache.BootstrapTTL is still an active web device of the user,
//  3. else a new device.
//
// The second step bridges the requests before a queued cookie comes back,
// such as a login and its two-factor challenge, which would otherwise create
// two devices for one browser. A resolver of your own should keep it.
type DefaultResolver struct{}

// ResolveOrCreate returns the visit's device, written with the visit's
// details.
func (DefaultResolver) ResolveOrCreate(ctx context.Context, userID string, visit Visit) (Device, error) {
	s := From(ctx)
	user, err := s.userKey(userID)
	if err != nil {
		return Device{}, err
	}
	store := s.cache(ctx)
	bootstrapKey := ""
	if sessionID := strings.TrimSpace(visit.SessionID); sessionID != "" {
		bootstrapKey = s.cacheKey("bootstrap", userID, sessionID)
	}

	var device *Device
	if strings.TrimSpace(visit.DeviceID) != "" {
		if device, err = s.activeDevice(ctx, userID, visit.DeviceID, true); err != nil {
			return Device{}, err
		}
	}
	if device == nil && bootstrapKey != "" {
		cached, found, err := store.Get[string](ctx, bootstrapKey)
		if err != nil {
			return Device{}, err
		}
		if found && strings.TrimSpace(cached) != "" {
			if device, err = s.activeDevice(ctx, userID, cached, true); err != nil {
				return Device{}, err
			}
		}
	}

	now := date.Now(ctx)
	details := db.Values{
		"os_family":  s.cfg.OSFamilies.Detect(visit.UserAgent),
		"user_agent": nullable(visit.UserAgent),
		"ip_address": nullable(s.cfg.IPMasker.Mask(visit.IP)),
		"updated_at": now,
	}

	id := ""
	if device != nil {
		id = device.ID
		if _, err := s.devices().WhereEq("id", s.deviceKeyOf(id)).Update(ctx, details); err != nil {
			return Device{}, err
		}
	} else {
		details[s.cfg.UserForeignKey] = user
		details["type"] = TypeWeb
		details["name"] = s.cfg.DeviceNames.Resolve(visit.UserAgent)
		details["created_at"] = now
		if id, err = s.insertDevice(ctx, details); err != nil {
			return Device{}, err
		}
	}

	if bootstrapKey != "" && s.cfg.Cache.BootstrapTTL > 0 {
		if err := store.Put(ctx, bootstrapKey, id, s.cfg.Cache.BootstrapTTL); err != nil {
			return Device{}, err
		}
	}

	created, err := s.findDevice(ctx, id)
	if err != nil || created == nil {
		return Device{}, err
	}

	return *created, nil
}

// insertDevice inserts a device row and returns its key as text.
func (s *DeviceSessions) insertDevice(ctx context.Context, row db.Values) (string, error) {
	if id := s.cfg.Keys.Primary.generate(); id != "" {
		row["id"] = id

		return id, s.devices().Insert(ctx, row)
	}
	id, err := s.devices().InsertGetID(ctx, row)
	if err != nil {
		return "", err
	}

	return strconv.FormatInt(id, 10), nil
}

// nullable stores an empty string as NULL, as an absent header or an
// unparsable address is.
func nullable(value string) any {
	if strings.TrimSpace(value) == "" {
		return nil
	}

	return value
}
