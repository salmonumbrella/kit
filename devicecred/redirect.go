package devicecred

import "net/http"

// NoRedirect copies client and stops at the first redirect, including
// redirects to the same host. A nil client uses http.DefaultClient.
// The caller owns the returned response body.
func NoRedirect(client *http.Client) *http.Client {
	if client == nil {
		client = http.DefaultClient
	}
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &c
}
