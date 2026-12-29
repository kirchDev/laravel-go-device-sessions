package devicesessions

import (
	"context"
	"crypto/rand"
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
// U needs a RememberToken field of type string or *string that its
// AuthRememberToken method returns, as the User model of a new application
// has, and its AuthIdentifier must return the users table's primary key.
//
// The users table's remember_token column never holds a token under Users. A
// value left in it from before is cleared the first time Users loads the user,
// because auth would otherwise reuse it at login instead of issuing a token
// that Users can bind to a device. Only the generation that auth starts when a
// user disables two-factor authentication stays there: auth signs it into
// sessions, so that one from before two-factor authentication never works
// again.
type Users[U auth.Authenticatable] struct {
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
	user, err := withoutColumnToken[U](ctx)(auth.Found(u.inner().Find(ctx, id)))
	if err != nil || user == nil {
		return nil, err
	}

	b := bindingOf(ctx)
	if b == nil || b.rememberedToken == "" || b.rememberedID != id || b.deviceID == "" {
		return user, nil
	}
	// A token of another generation is from before the user disabled
	// two-factor authentication.
	if generationOf(b.rememberedToken) != generationOf((*user).AuthRememberToken()) {
		return user, nil
	}
	// Without a user in the session, auth.Session is logging the user in from
	// the remember cookie, so this lookup is a use of the token. With one, the
	// token is only carried along, so a password change can renew the cookie.
	loggingIn := b.sessionUser() == ""
	live, err := From(ctx).rememberedBy(ctx, id, b.deviceID, b.rememberedToken, loggingIn)
	if err != nil {
		return nil, err
	}
	if live {
		setRememberToken(user, b.rememberedToken)
	}

	return user, nil
}

// FindForLogin returns the user matching the login identifier.
func (u Users[U]) FindForLogin(ctx context.Context, login string) (*U, error) {
	return withoutColumnToken[U](ctx)(auth.Found(u.inner().FindForLogin(ctx, login)))
}

// FindByEmail returns the user with the email address, for password resets.
func (u Users[U]) FindByEmail(ctx context.Context, email string) (*U, error) {
	return withoutColumnToken[U](ctx)(auth.Found(u.inner().FindByEmail(ctx, email)))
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

// UpdateTwoFactor stores or removes the user's two-factor credentials, when
// Inner can. Removing them rotates the user's remember token, which Users binds
// to the request's device if that is where the user is remembered, instead of
// leaving it in the users table.
func (u Users[U]) UpdateTwoFactor(ctx context.Context, user *U, update auth.TwoFactorUpdate) (*U, error) {
	updater, ok := u.inner().(auth.TwoFactorUpdater[U])
	if !ok {
		return nil, fmt.Errorf("devicesessions: %T can't update two-factor credentials: implement auth.TwoFactorUpdater on it", u.inner())
	}

	held := (*user).AuthRememberToken()
	var updated *U
	err := db.Transaction(ctx, func(ctx context.Context) error {
		var err error
		updated, err = withoutColumnToken[U](ctx)(updater.UpdateTwoFactor(ctx, user, update))
		if err != nil || updated == nil {
			return err
		}
		if !update.IsDisable() {
			// The user Inner loaded lacks the token this request is
			// remembered by, which auth needs to renew the cookie.
			if generationOf(held) == generationOf((*updated).AuthRememberToken()) {
				setRememberToken(updated, held)
			}

			return nil
		}

		setRememberToken(updated, update.RememberToken())
		if b := bindingOf(ctx); b != nil && held != "" && b.rememberedToken == held {
			return u.UpdateRememberToken(ctx, updated, update.RememberToken())
		}

		return nil
	})
	if err != nil {
		return nil, err
	}

	return updated, nil
}

// UpdateRememberToken binds token to the request's device instead of storing
// it on the user. At a login, it resolves the browser's device, or creates
// one, and queues the device cookie when the browser lacks it. When the
// session already holds this user, which is how auth rotates the token as the
// user logs out, it replaces the token of the browser's existing device only,
// so a logout never creates a device.
//
// It never writes the token to the user or the users table. It returns a
// [NotBound] error on a route without the [Bind] middleware.
func (u Users[U]) UpdateRememberToken(ctx context.Context, user *U, token string) error {
	if strings.TrimSpace(token) == "" {
		return nil
	}
	b := bindingOf(ctx)
	if b == nil {
		return NotBound{Operation: "a remember-me login"}
	}
	if user == nil {
		return errors.New("devicesessions: no user to bind a remember token to")
	}
	if !holdsRememberToken[U]() {
		return fmt.Errorf("devicesessions: %s can't be remembered: give it a RememberToken field of type *string that its AuthRememberToken method returns", reflect.TypeFor[U]())
	}

	userID := (*user).AuthIdentifier()

	return b.issue(ctx, userID, token, b.sessionUser() != userID)
}

// withoutColumnToken returns a function that takes the result of a lookup and
// clears a remember token left in the users table's column, in the row and on
// the loaded user, without touching updated_at.
//
// A token of a generation leaves "<generation>:" in the row. The loaded user
// then holds a new token of that generation, because auth reads the generation
// from it to check the session, and uses the token as it is at a remember-me
// login, which bindLogin then binds.
func withoutColumnToken[U auth.Authenticatable](ctx context.Context) func(user *U, err error) (*U, error) {
	return func(user *U, err error) (*U, error) {
		if err != nil || user == nil {
			return nil, err
		}
		column := (*user).AuthRememberToken()
		if column == "" {
			return user, nil
		}
		generation := generationOf(column)
		if column != generation {
			values := db.Values{"remember_token": nil}
			if generation != "" {
				values["remember_token"] = generation
			}
			if _, ok := reflect.TypeFor[U]().FieldByName("UpdatedAt"); ok {
				values["updated_at"] = db.Raw("updated_at")
			}
			if _, err := model.Query[U]().WhereEq("id", (*user).AuthIdentifier()).Update(db.Writer(ctx), values); err != nil {
				return nil, err
			}
		}
		if generation != "" {
			generation += rand.Text() + rand.Text()
		}
		setRememberToken(user, generation)

		return user, nil
	}
}

// generationLength is the length of the prefix that auth gives the remember
// tokens it issues once a user disabled two-factor authentication.
const generationLength = 20

// generationOf returns the token's generation with the colon that ends it, or
// "" for a token without one.
func generationOf(token string) string {
	generation, _, ok := strings.Cut(token, ":")
	if !ok || len(generation) != generationLength {
		return ""
	}

	return generation + ":"
}

// holdsRememberToken reports whether a token that setRememberToken stores on a
// U comes back from its AuthRememberToken method, as auth reads it.
func holdsRememberToken[U auth.Authenticatable]() bool {
	const probe = "probe"
	user := new(U)
	setRememberToken(user, probe)

	return (*user).AuthRememberToken() == probe
}

// setRememberToken sets the user's RememberToken field, or clears it for an
// empty token.
func setRememberToken[U any](user *U, token string) {
	field := reflect.ValueOf(user).Elem().FieldByName("RememberToken")
	switch {
	case !field.IsValid():
	case token == "":
		field.SetZero()
	case field.Kind() == reflect.Pointer && field.Type().Elem().Kind() == reflect.String:
		value := reflect.New(field.Type().Elem())
		value.Elem().SetString(token)
		field.Set(value)
	case field.Kind() == reflect.String:
		field.SetString(token)
	}
}
