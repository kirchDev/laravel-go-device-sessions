package devicesessions

import (
	"context"

	"go.laravel.com/auth"
	"go.laravel.com/event"
	"go.laravel.com/web"
)

// DeviceTouched is dispatched when [DeviceSessions.Touch] writes a device's
// last-seen time, never on a throttled call. Listen to it to keep a "last
// seen" of your own, such as a column on your users table, which the package
// doesn't assume exists. A listener then runs once per device and throttle
// window rather than on every request.
type DeviceTouched struct {
	// UserID is the ID of the user the device belongs to, as text.
	UserID string
	// Device is the device with its new timestamps.
	Device Device
}

// OtherDeviceLogout announces that a user was logged out on their other
// devices. [LogoutOtherDevices] dispatches it, and so may an application that
// logs the other devices out itself. While Config.Events allows it, the
// package answers it by revoking every other device of the user.
type OtherDeviceLogout struct {
	// UserID is the ID of the user, as text.
	UserID string
	// CurrentDeviceID is the device to keep. Empty, the listener reads
	// [CurrentDeviceID] from the context it runs with, and does nothing when
	// that is empty too.
	CurrentDeviceID string
}

// LogoutOtherDevices logs the user out on their other devices and revokes
// those devices. It calls auth.UpdatePassword with password, which ends every
// other session and remember cookie of the user and keeps this one, then
// dispatches [OtherDeviceLogout]. Confirm the password first, such as with
// the auth.CurrentPassword rule.
func LogoutOtherDevices(r *web.Request, password string) error {
	if err := auth.UpdatePassword(r, password); err != nil {
		return err
	}

	return event.Dispatch(r, OtherDeviceLogout{UserID: auth.ID(r), CurrentDeviceID: CurrentDeviceID(r)})
}

// revokeOnOtherDeviceLogout revokes every device of the user but the current
// one.
func revokeOnOtherDeviceLogout(ctx context.Context, e OtherDeviceLogout) error {
	current := e.CurrentDeviceID
	if current == "" {
		current = CurrentDeviceID(ctx)
	}

	return From(ctx).RevokeOthers(ctx, e.UserID, current)
}
