package config

import (
	"encoding/base64"
	"strings"
)

// hasAuthorization reports whether h has an Authorization key, in any case.
func hasAuthorization(h map[string]string) bool {
	for k := range h {
		if strings.EqualFold(k, "Authorization") {
			return true
		}
	}
	return false
}

// BasicAuthScrubValues returns, for every basic_auth of checks (check
// level and steps; the checks are already interpolated) whose password
// is not empty: the password and base64(username + ":" + password).
// A password that still contains a flow variable (${name}) is skipped,
// since that text is not what is sent; the base64 form is skipped when
// either the username or the password contains one. A literal password
// is still scrubbed when only the username is a flow variable.
func BasicAuthScrubValues(checks []Check) []string {
	var out []string
	add := func(ba *BasicAuth) {
		if ba == nil || ba.Password == nil || *ba.Password == "" {
			return
		}
		if flowVarRe.MatchString(*ba.Password) {
			return
		}
		out = append(out, *ba.Password)
		if !flowVarRe.MatchString(ba.Username) {
			out = append(out, base64.StdEncoding.EncodeToString([]byte(ba.Username+":"+*ba.Password)))
		}
	}
	for _, c := range checks {
		add(c.BasicAuth)
		for _, s := range c.Steps {
			add(s.BasicAuth)
		}
	}
	return out
}
