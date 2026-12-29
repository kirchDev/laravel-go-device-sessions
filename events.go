package devicesessions

import (
	"context"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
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

// listenersFor returns the package's listeners for the authentication events
// of user type U. Auth reports an error they return instead of failing the
// login or logout.
func listenersFor[U auth.Authenticatable](cfg Config) []laravel.Listener {
	listeners := []laravel.Listener{
		laravel.ListenAtDispatch(bindLogin[U]),
		laravel.ListenAtDispatch(bindChallenge[U]),
		laravel.ListenAtDispatch(forgetOnLogout[U]),
	}
	if cfg.Events.Enabled && cfg.Events.RevokeOtherDevicesOnOtherDeviceLogout {
		listeners = append(listeners,
			laravel.ListenAtDispatch(func(ctx context.Context, e auth.OtherDevicesLoggedOut[U]) error {
				return revokeOtherDevices(ctx, e.User)
			}),
			// Both end the user's other sessions and remember cookies too,
			// without an OtherDevicesLoggedOut of their own.
			laravel.ListenAtDispatch(func(ctx context.Context, e auth.TwoFactorEnabled[U]) error {
				return revokeOtherDevices(ctx, e.User)
			}),
			laravel.ListenAtDispatch(func(ctx context.Context, e auth.TwoFactorDisabled[U]) error {
				return revokeOtherDevices(ctx, e.User)
			}),
		)
	}

	return listeners
}

// bindLogin binds the remember token of a login whose user already held one,
// because auth uses that token without passing it to
// [Users.UpdateRememberToken]. The user holds one when they once disabled
// two-factor authentication, or when the application loaded them itself with a
// token left in the users table.
func bindLogin[U auth.Authenticatable](ctx context.Context, e auth.LoggedIn[U]) error {
	token := e.User.AuthRememberToken()
	b := bindingOf(ctx)
	if !e.Remember || token == "" || b == nil {
		return nil
	}
	userID := e.User.AuthIdentifier()
	if deviceID := b.visit().DeviceID; deviceID != "" {
		// The remember cookie logged the user in with a token that is
		// already bound.
		if bound, err := From(ctx).rememberedBy(ctx, userID, deviceID, token, false); err != nil || bound {
			return err
		}
	}

	return b.issue(ctx, userID, token, true)
}

// bindChallenge binds the device when auth stops a login for a two-factor
// code, so the login that completes it finds the same device.
func bindChallenge[U auth.Authenticatable](ctx context.Context, e auth.TwoFactorChallenged[U]) error {
	b := bindingOf(ctx)
	if b == nil {
		return nil
	}
	_, err := b.resolve(ctx, e.User.AuthIdentifier())

	return err
}

// forgetOnLogout revokes the remember token of the device that
// auth.LogoutCurrentDevice signed out. Auth keeps the token there, because
// without this package the user's other devices share it.
func forgetOnLogout[U auth.Authenticatable](ctx context.Context, e auth.CurrentDeviceLoggedOut[U]) error {
	return From(ctx).forgetToken(ctx, e.User.AuthIdentifier(), CurrentDeviceID(ctx))
}

// revokeOtherDevices revokes every device of the user but the current one.
func revokeOtherDevices[U auth.Authenticatable](ctx context.Context, user U) error {
	return From(ctx).RevokeOthers(ctx, user.AuthIdentifier(), CurrentDeviceID(ctx))
}
