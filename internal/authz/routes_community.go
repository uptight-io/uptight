//go:build !pro

package authz

// editionRoutes are the routes only this edition registers: none. The paid
// edition replaces this file with its own list (its vulnerability and
// remediation routes), next to the handlers that serve them.
var editionRoutes []Route
