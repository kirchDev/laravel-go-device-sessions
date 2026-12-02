package devicesessions

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/model"
)

// Users finds and updates users for authentication, as Inner does, but keeps
// their remember tokens on device rows instead of in the users table's
// remember_token column. Register it for your user type in bootstrap/app.go:
//
//	Users: []laravel.UserProvider{laravel.Users[models.User](devicesessions.Users[models.User]{})},
//
// A remember cookie then logs a browser back in only together with the device
// cookie of the device its token belongs to, and each device holds one live
// token, replaced at every remember-me login on it.
//
// The users table's remember_token column is unused under Users. A value left
// in it from before is cleared the first time Users loads the user, because
// auth would otherwise reuse it at login instead of issuing a token that Users
// can bind to a device.
type Users[U any] struct {
	// Inner finds and updates the users. Nil uses auth.ModelUsers[U].
	Inner auth.Users[U]
}

func (u Users[U]) inner() auth.Users[U] {
	if u.Inner == nil {
		return auth.ModelUsers[U]{}
	}

	return u.Inner
}

// Find returns the user with the given ID. When the request carries a
// remember cookie for that user and the device cookie of the device its token
// belongs to, the returned user holds the token in its RememberToken field for
// the rest of the request, which is how auth.Session accepts the cookie. A
// remember cookie that logs the user in marks its token and device as used.
func (u Users[U]) Find(ctx context.Context, id string) (*U, error) {
	user, err := u.inner().Find(ctx, id)
	if err != nil || user == nil {
		return user, err
	}
	if err := forgetColumnToken(ctx, user); err != nil {
		return nil, err
	}

	b := bindingOf(ctx)
	if b == nil || b.rememberedToken == "" || b.rememberedID != id || b.deviceID == "" {
		return user, nil
	}
	// Without a user in the session, auth.Session is logging the user in from
	// the remember cookie, so this lookup is a use of the token. With one, the
	// token is only carried along, so a password change can renew the cookie.
	loggingIn := b.sessionUser() == ""
	remembered, err := From(ctx).rememberedBy(ctx, id, b.deviceID, b.rememberedToken, loggingIn)
	if err != nil {
		return nil, err
	}
	if remembered {
		setRememberToken(user, b.rememberedToken)
	}

	return user, nil
}

// FindForLogin returns the user matching the login identifier.
func (u Users[U]) FindForLogin(ctx context.Context, login string) (*U, error) {
	user, err := u.inner().FindForLogin(ctx, login)
	if err != nil || user == nil {
		return user, err
	}
	if err := forgetColumnToken(ctx, user); err != nil {
		return nil, err
	}

	return user, nil
}

// UpdatePassword stores the password hash, as Inner does.
func (u Users[U]) UpdatePassword(ctx context.Context, user *U, hash string) error {
	return u.inner().UpdatePassword(ctx, user, hash)
}

// MarkEmailAsVerified marks the user's email as verified, when Inner can.
func (u Users[U]) MarkEmailAsVerified(ctx context.Context, user *U) error {
	verifier, ok := u.inner().(auth.EmailVerifier[U])
	if !ok {
		return fmt.Errorf("devicesessions: %T can't mark an email as verified: implement auth.EmailVerifier on it", u.inner())
	}

	return verifier.MarkEmailAsVerified(ctx, user)
}

// UpdateRememberToken binds token to the request's device instead of storing
// it on the user. At a login, it resolves the browser's device, or creates
// one, and queues the device cookie when the browser lacks it. When the
// session already holds this user, which is how auth rotates the token as the
// user logs out, it replaces the token of the browser's existing device only,
// so a logout never creates a device.
//
// It never writes the token to the user or the users table. It returns a
// [NotBound] error on a route without the web group's [Bind] middleware.
func (u Users[U]) UpdateRememberToken(ctx context.Context, user *U, token string) error {
	if strings.TrimSpace(token) == "" {
		return nil
	}
	b := bindingOf(ctx)
	if b == nil {
		return NotBound{Operation: "a remember-me login"}
	}
	userID, err := userIDOf(user)
	if err != nil {
		return err
	}

	s := From(ctx)
	visit := b.visit()
	device, err := s.issueRememberToken(ctx, userID, visit, token, b.sessionUser() != userID)
	if err != nil || device == nil {
		return err
	}
	b.bound(device.ID, s.cfg.Cookies.Make)

	return nil
}

// forgetColumnToken clears a remember token left in the users table's column,
// in the row and on the loaded user, without touching updated_at.
func forgetColumnToken[U any](ctx context.Context, user *U) error {
	field := rememberTokenField(user)
	if !field.IsValid() || textOf(field) == "" {
		return nil
	}
	id, err := idField(user)
	if err != nil {
		return err
	}
	values := db.Values{"remember_token": nil}
	if _, ok := reflect.TypeFor[U]().FieldByName("UpdatedAt"); ok {
		values["updated_at"] = db.Raw("updated_at")
	}
	if _, err := model.Query[U]().Where("id", "=", id.Interface()).Update(ctx, values); err != nil {
		return err
	}
	field.SetZero()

	return nil
}

func rememberTokenField[U any](user *U) reflect.Value {
	return reflect.ValueOf(user).Elem().FieldByName("RememberToken")
}

func setRememberToken[U any](user *U, token string) {
	field := rememberTokenField(user)
	switch {
	case !field.IsValid():
	case field.Kind() == reflect.Pointer && field.Type().Elem().Kind() == reflect.String:
		value := reflect.New(field.Type().Elem())
		value.Elem().SetString(token)
		field.Set(value)
	case field.Kind() == reflect.String:
		field.SetString(token)
	}
}

// textOf returns a string or *string field's value.
func textOf(field reflect.Value) string {
	switch {
	case field.Kind() == reflect.String:
		return field.String()
	case field.Kind() == reflect.Pointer && field.Type().Elem().Kind() == reflect.String && !field.IsNil():
		return field.Elem().String()
	}

	return ""
}

func idField[U any](user *U) (reflect.Value, error) {
	field := reflect.ValueOf(user).Elem().FieldByName("ID")
	if !field.IsValid() {
		return reflect.Value{}, fmt.Errorf("devicesessions: %s has no ID field, which auth needs too", reflect.TypeFor[U]())
	}

	return field, nil
}

// userIDOf returns the user's ID as text, the way auth.ID reports it.
func userIDOf[U any](user *U) (string, error) {
	if user == nil {
		return "", errors.New("devicesessions: no user to bind a remember token to")
	}
	field, err := idField(user)
	if err != nil {
		return "", err
	}

	return fmt.Sprint(field.Interface()), nil
}
