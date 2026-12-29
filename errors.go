package devicesessions

import (
	"fmt"
	"net/http"
)

// DeviceNotFound is returned by [DeviceSessions.Device] when the user has no
// active device with the ID. It answers 404, so a handler may pass it to
// web.Fail as it is.
type DeviceNotFound struct {
	ID string
}

func (e DeviceNotFound) Error() string {
	return fmt.Sprintf("devicesessions: the user has no active device %q", e.ID)
}

// StatusCode returns 404.
func (DeviceNotFound) StatusCode() int { return http.StatusNotFound }

// NotBound is returned when an operation needs the request behind its
// context, but the route doesn't run the [Bind] middleware, such as an API route
// without [Session] or an application that removed it. It answers 500, because
// the mistake is in the application's setup, not in the request.
type NotBound struct {
	Operation string
}

func (e NotBound) Error() string {
	return fmt.Sprintf("devicesessions: %s needs the devicesessions.Bind middleware, which the package appends to the web group: run it on web routes, or on API routes with devicesessions.Session and StatefulAPI, and don't remove Bind", e.Operation)
}

// StatusCode returns 500.
func (NotBound) StatusCode() int { return http.StatusInternalServerError }
