package devicesessions

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"sync"

	"go.laravel.com/auth"
	"go.laravel.com/session"
	"go.laravel.com/web"
)

// rememberCookie is the cookie in which auth.Session keeps a remembered
// user's ID and remember token, as JSON.
const rememberCookie = "remember_web"

// Bind is the middleware that lets [Users] and [BindDevice] see the request
// behind a context: its device cookie, remember cookie, user agent, address
// and session. It also sets the device cookie they queue on the response.
//
// [DeviceSessions.Register] appends it to the web group, after
// StartSession, so it runs before the application's auth.Session, which the
// application appends after every package's middleware. API routes need
// [Session] instead. Removing Bind turns device-bound remember-me off: [Users]
// then refuses to issue a token.
type Bind struct{}

// Handle records the request for the rest of the pipeline and sets any queued
// device cookie on the response.
func (Bind) Handle(r *web.Request, next web.Next) *web.Response {
	b := &binding{
		deviceID:  strings.TrimSpace(r.CookieValue(From(r).cfg.Cookie.Name)),
		userAgent: r.UserAgent(),
		ip:        r.IP(),
	}
	if r.HasSession() {
		b.session = r.Session()
	}
	var remembered struct {
		ID    string `json:"id"`
		Token string `json:"token"`
	}
	if value := r.CookieValue(rememberCookie); value != "" && json.Unmarshal([]byte(value), &remembered) == nil {
		b.rememberedID, b.rememberedToken = remembered.ID, remembered.Token
	}

	res := next(r.WithContext(context.WithValue(r.Context(), bindingKey{}, b)))
	if c := b.queuedCookie(); c != nil && res != nil {
		res.WithCookie(c)
	}

	return res
}

type bindingKey struct{}

// binding is one request as [Bind] recorded it.
type binding struct {
	deviceID        string
	userAgent       string
	ip              string
	session         *session.Session
	rememberedID    string
	rememberedToken string

	mu      sync.Mutex
	current string
	queued  *http.Cookie
}

func bindingOf(ctx context.Context) *binding {
	b, _ := ctx.Value(bindingKey{}).(*binding)

	return b
}

// visit returns the request's visit. A device already bound in this request
// stands in for the cookie, which reaches the browser only with the
// response. The session ID is read now, because the session may have been
// given a new one since the request began.
func (b *binding) visit() Visit {
	visit := Visit{DeviceID: b.deviceID, UserAgent: b.userAgent, IP: b.ip}
	if current := b.currentDevice(); current != "" {
		visit.DeviceID = current
	}
	if b.session != nil {
		visit.SessionID = b.session.ID()
	}

	return visit
}

// resolve finds or creates the user's device for the request and binds it.
func (b *binding) resolve(ctx context.Context, userID string) (Device, error) {
	s := From(ctx)
	device, err := s.cfg.Resolver.ResolveOrCreate(ctx, userID, b.visit())
	if err != nil {
		return Device{}, err
	}
	b.bound(device.ID, s.cfg.Cookies.Make)

	return device, nil
}

// issue makes token the one live remember token of the request's device. With
// create off, it does nothing for a browser without a device.
func (b *binding) issue(ctx context.Context, userID, token string, create bool) error {
	s := From(ctx)
	device, err := s.issueRememberToken(ctx, userID, b.visit(), token, create)
	if err != nil || device == nil {
		return err
	}
	b.bound(device.ID, s.cfg.Cookies.Make)

	return nil
}

// sessionUser returns the user ID the session holds, or "".
func (b *binding) sessionUser() string {
	if b.session == nil {
		return ""
	}
	id, _ := b.session.Value[string](session.UserIDKey)

	return id
}

// bound records deviceID as the request's device and queues its cookie when
// the browser doesn't carry it yet.
func (b *binding) bound(deviceID string, cookie func(string) *http.Cookie) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.current = deviceID
	if b.deviceID != deviceID {
		b.queued = cookie(deviceID)
	}
}

func (b *binding) currentDevice() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.current
}

func (b *binding) queuedCookie() *http.Cookie {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.queued
}

// Session is auth.Session for an application that turns on StatefulAPI, which
// lets a browser call API routes with its cookies. Append it to the web group in
// place of auth.Session:
//
//	m.Web.Append(devicesessions.Session[models.User]{})
//	m.StatefulAPI = true
//
// Laravel builds the API group's authentication from the web group's session,
// cookie and authentication middleware only, so it would leave [Bind] out. Auth
// then finds no device for the remember cookie and makes the browser forget it.
type Session[U auth.Authenticatable] struct {
	auth.Session[U]
}

// APIGuard builds the application's API middleware with [Bind] in front of the
// session's authentication. Laravel calls it when the application starts.
func (m Session[U]) APIGuard(tokens bool, cookies web.Stack) (web.Middleware, reflect.Type) {
	if len(cookies) > 0 {
		cookies.Append(Bind{})
	}

	return m.Session.APIGuard(tokens, cookies)
}

// Track is the middleware that resolves the logged-in user's device on every
// request, touches it (throttled), makes it the request's [CurrentDeviceID],
// and sets the device cookie when the browser doesn't carry the right one. It
// does nothing for a guest, or on a request without a session, such as one that a
// personal access token authenticates: that client isn't a browser.
//
// The package doesn't add it anywhere: attach it to your authenticated
// routes, after auth.Authenticate:
//
//	route.Middleware(auth.Authenticate{}, devicesessions.Track{}).Group(...)
type Track struct{}

// Handle tracks the request's device and runs next.
func (Track) Handle(r *web.Request, next web.Next) *web.Response {
	userID := auth.ID(r)
	if userID == "" || !r.HasSession() {
		return next(r)
	}

	s := From(r)
	b := bindingOf(r)
	visit := Visit{
		DeviceID:  strings.TrimSpace(r.CookieValue(s.cfg.Cookie.Name)),
		UserAgent: r.UserAgent(),
		IP:        r.IP(),
		SessionID: r.Session().ID(),
	}

	device, err := s.cfg.Resolver.ResolveOrCreate(r, userID, visit)
	if err != nil {
		return web.Fail(err)
	}
	if err := s.Touch(r, userID, device); err != nil {
		return web.Fail(err)
	}

	ctx := context.WithValue(r.Context(), currentKey{}, device.ID)
	if b != nil {
		b.bound(device.ID, s.cfg.Cookies.Make)

		return next(r.WithContext(ctx))
	}

	res := next(r.WithContext(ctx))
	if visit.DeviceID != device.ID && res != nil {
		res.WithCookie(s.cfg.Cookies.Make(device.ID))
	}

	return res
}

type currentKey struct{}

// CurrentDeviceID returns the ID of the device that ctx's request runs on:
// the one [Track] resolved, else the one a login or [BindDevice] bound in this
// request, else the device cookie's value. It returns "" when none is known,
// such as in a job.
//
// The cookie's value is what the browser claims, not a checked device: use
// [DeviceSessions.CurrentDevice] to load the user's active device.
func CurrentDeviceID(ctx context.Context) string {
	if id, ok := ctx.Value(currentKey{}).(string); ok && id != "" {
		return id
	}
	if b := bindingOf(ctx); b != nil {
		if current := b.currentDevice(); current != "" {
			return current
		}

		return b.deviceID
	}

	return ""
}

// BindDevice resolves the user's device for the request and queues its
// cookie, for a login of your own that stops before the user is logged in. The
// package calls it itself when auth starts its two-factor challenge. When the
// login completes with remember-me, the token binds to the same device: through
// the cookie if the browser sent it back, or else through the session's
// bootstrap cache entry.
//
// It returns a [NotBound] error on a route without the [Bind] middleware.
func BindDevice(r *web.Request, userID string) (Device, error) {
	b := bindingOf(r)
	if b == nil {
		return Device{}, NotBound{Operation: "BindDevice"}
	}

	return b.resolve(r, userID)
}
