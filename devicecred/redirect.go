package devicecred

import (
	"net/http"
	"time"
)

// NoRedirect copies client and stops at the first redirect, including
// redirects to the same host. A nil client uses a 30-second timeout.
// The caller owns the returned response body.
func NoRedirect(client *http.Client) *http.Client {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &c
}
