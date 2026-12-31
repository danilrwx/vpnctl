package agent

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/danilrwx/vpnctl-go/internal/render"
)

// selectedExit follows the running sing-box groups, not the desired policy.
// A missing controller (including Xray) is not a failure of the SSH probe.
func selectedExit(endpoint string) string {
	client := &http.Client{Timeout: 500 * time.Millisecond, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	resp, err := client.Get(endpoint)
	if err != nil {
		return ""
	}

	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return ""
	}

	var body struct {
		Proxies map[string]struct {
			Now string `json:"now"`
		} `json:"proxies"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body); err != nil {
		return ""
	}

	tag := "exit-auto"
	for range 3 {
		tag = body.Proxies[tag].Now
		if tag == "" {
			return ""
		}

		if name, ok := strings.CutPrefix(tag, "link-"); ok {
			return name
		}
	}

	return ""
}

const proxiesURL = "http://" + render.StatsAPI + "/proxies"
