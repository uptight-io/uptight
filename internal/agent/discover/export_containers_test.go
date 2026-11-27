package discover

import "net/http"

// EngineDo sends any request through c's guarded transport, for the
// allowlist tests.
func EngineDo(c *EngineClient, method, path string) (*http.Response, error) {
	req, err := http.NewRequest(method, "http://"+engineHost+path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.hc.Do(req)
	if err == nil {
		resp.Body.Close()
	}
	return resp, err
}
