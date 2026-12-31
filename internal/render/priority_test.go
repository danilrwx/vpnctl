package render

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/danilrwx/vpnctl-go/internal/state"
)

func priorityFixture() *state.State {
	st := probeFixture(state.Entry, "")
	for _, name := range []string{"paused", "primary", "backup"} {
		st.Hosts[name] = state.Host{Role: state.Exit, IP: "192.0.2.1"}
		st.Links = append(st.Links, state.Link{From: "node", To: name, Protocols: []string{"awg"}, Policy: "fixed", Paused: name == "paused"})
	}

	st.Routing["node"] = state.Routing{
		Exit: state.ExitPolicy{Policy: "priority", Prefer: "primary", URLTest: state.URLTest{IntervalS: 45, ToleranceMS: 30}},
		DNS:  state.DNS{Remote: "1.1.1.1"},
		Groups: state.Groups{All: []state.Rule{
			{Match: state.Match{Port: []int{123}}, Action: state.Action{Kind: state.ActionLink, Link: "paused"}},
			{Action: state.Action{Kind: state.ActionLink, Link: "auto"}},
		}},
	}

	return st
}

func TestPriorityConfig(t *testing.T) {
	st := priorityFixture()

	body, err := SingBoxConfig(st, "node", testDay())
	if err != nil {
		t.Fatal(err)
	}

	var cfg struct {
		Outbounds []struct {
			Tag, Type, Default, URL, Interval string
			Tolerance                         int
			Outbounds                         []string
			Interrupt                         bool `json:"interrupt_exist_connections"`
		}
	}
	if err := json.Unmarshal([]byte(body), &cfg); err != nil {
		t.Fatal(err)
	}

	groups := 0

	for _, g := range cfg.Outbounds {
		switch g.Tag {
		case "exit-auto":
			groups++

			if g.Type != "selector" || !g.Interrupt || g.Default != "exit-fallback" || !slices.Equal(g.Outbounds, []string{"exit-fallback", "link-primary"}) {
				t.Errorf("unexpected selector: %+v", g)
			}
		case "exit-fallback":
			groups++

			if g.Type != "urltest" || g.URL != ProbeURL || g.Interval != "45s" || g.Tolerance != 30 || !slices.Equal(g.Outbounds, []string{"link-backup", "link-primary"}) {
				t.Errorf("unexpected fallback: %+v", g)
			}
		}
	}

	if groups != 2 || !strings.Contains(body, `"detour": "exit-auto"`) || !strings.Contains(body, `"outbound": "exit-auto"`) {
		t.Errorf("expected DNS and routing through priority selector: %s", body)
	}
}

func TestPriorityProbeScope(t *testing.T) {
	st := priorityFixture()
	if strings.Contains(probeScript(st, "node", engineXray), "/proxies/") {
		t.Fatal("Clash API used on Xray")
	}

	for _, policy := range []string{"fixed", "auto"} {
		r := st.Routing["node"]
		r.Exit.Policy, r.Exit.Prefer = policy, "backup"

		st.Routing["node"] = r
		if strings.Contains(probeScript(st, "node", engineSingBox), "/proxies/") {
			t.Fatalf("probe overrides %s exit", policy)
		}

		outs, _, err := linkOutbounds(st, "node")
		if err != nil {
			t.Fatal(err)
		}

		g := outs[len(outs)-1].(map[string]any)
		if g["tag"] != "exit-auto" || !slices.Equal(g["outbounds"].([]string), []string{"link-backup", "link-primary"}) ||
			(policy == "fixed" && (g["type"] != "selector" || g["default"] != "link-backup")) ||
			(policy == "auto" && g["type"] != "urltest") {
			t.Errorf("unexpected %s exit: %v", policy, g)
		}
	}
}

func TestPausedRouting(t *testing.T) {
	st := priorityFixture()
	for _, policy := range []string{"priority", "auto", "fixed"} {
		r := st.Routing["node"]
		r.Exit.Policy, r.Exit.Prefer = policy, "paused"
		st.Routing["node"] = r

		sb, err := SingBoxConfig(st, "node", testDay())
		if err != nil {
			t.Fatal(err)
		}

		xr, err := XrayConfig(st, "node", testDay())
		if err != nil {
			t.Fatal(err)
		}

		for _, body := range []string{sb, xr} {
			if strings.Contains(body, "paused") || !strings.Contains(body, `"awg2"`) || !strings.Contains(body, `"awg3"`) || strings.Contains(body, `"awg1"`) {
				t.Errorf("%s: paused link used or interfaces renumbered: %s", policy, body)
			}
		}

		if !strings.Contains(sb, `"action": "reject"`) || !strings.Contains(xr, `"outboundTag": "block"`) {
			t.Error("pinned traffic must not leak via direct")
		}

		if strings.Contains(probeScript(st, "node", engineSingBox), "/proxies/") {
			t.Error("probing paused preference")
		}
	}

	var plan state.ProbePlan
	if err := json.Unmarshal([]byte(probePlanJSON(st, "node")), &plan); err != nil {
		t.Fatal(err)
	}

	if len(plan.Links) != 2 || plan.Links[0].To != "primary" || plan.Links[1].To != "backup" {
		t.Fatalf("probe plan: %+v", plan)
	}
}

func TestPriorityProbeTransitions(t *testing.T) {
	st := priorityFixture()
	// Exercise both the URL segment and JSON body as shell literals.
	name := `primary'"; touch injected; echo '$(touch injected)`
	st.Links[1].To = name
	r := st.Routing["node"]
	r.Exit.Prefer = name
	st.Routing["node"] = r
	dir := t.TempDir()
	// Run the timer script with a healthy SOCKS stub. Only the local Clash
	// requests go to curl; all probe state stays in the test directory.
	probe := strings.ReplaceAll(probeScript(st, "node", engineSingBox), "/var/lib/vpnctl", "./state")
	probe = `curl() {
  case "$*" in
    *--socks5-hostname*) echo 204 ;;
    *) command curl "$@" ;;
  esac
}
` + probe

	for _, tick := range []struct {
		status     int
		body, want string
	}{
		{200, `{"delay":950}`, "link-" + name},
		{504, `{"message":"timeout"}`, "exit-fallback"},
		{200, `{"delay":0}`, "exit-fallback"},
		{200, `{"delay":1200}`, "link-" + name},
	} {
		var selected string

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			switch req.Method {
			case "GET":
				if req.URL.Path != "/proxies/link-"+name+"/delay" || req.URL.Query().Get("url") != ProbeURL || req.URL.Query().Get("timeout") == "" {
					t.Errorf("unexpected delay request: %s", req.URL)
				}

				w.WriteHeader(tick.status)
				_, _ = io.WriteString(w, tick.body)
			case "PUT":
				var body struct{ Name string }
				if req.URL.Path != "/proxies/exit-auto" || json.NewDecoder(req.Body).Decode(&body) != nil {
					t.Error("invalid selector update")
				}

				selected = body.Name

				w.WriteHeader(http.StatusNoContent)
			default:
				t.Errorf("unexpected method: %s", req.Method)
			}
		}))
		script := strings.ReplaceAll(probe, "http://"+StatsAPI, srv.URL)
		cmd := exec.Command("/bin/sh", "-uc", script)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()

		srv.Close()

		if err != nil || selected != tick.want {
			t.Fatalf("%s: selected %q, want %q (%v: %s)", tick.body, selected, tick.want, err, out)
		}
	}

	if _, err := os.Stat(filepath.Join(dir, "injected")); !os.IsNotExist(err) {
		t.Fatal("preferred name executed as shell code")
	}
}
