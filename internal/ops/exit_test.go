package ops

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/danilrwx/vpnctl-go/internal/state"
)

func twoExits(t *testing.T) *state.State {
	t.Helper()
	st := fixture(t)
	st.Hosts["c"] = st.Hosts["b"]
	st.Inbounds["c"] = st.Inbounds["b"]
	st.Links = append(st.Links, state.Link{From: "a", To: "c", Protocols: []string{"reality"}})
	st.FillStubSecrets()

	return st
}

// Snapshot nested maps and slices too, so an in-place reroute cannot change the expectation.
func exitSnapshot(t *testing.T, st *state.State) string {
	t.Helper()

	b, err := json.Marshal([]any{st.Links, st.Secrets.Links, st.Routing})
	if err != nil {
		t.Fatal(err)
	}

	return string(b)
}

func TestSetLinkPaused(t *testing.T) {
	st := twoExits(t)
	if _, err := ExitPolicySet(st, "a", "priority", "c"); err != nil {
		t.Fatal(err)
	}

	if _, err := RuleAdd(st, "a", "full", RuleInput{Domains: []string{"example.org"}, Action: "link:auto"}); err != nil {
		t.Fatal(err)
	}

	before := exitSnapshot(t, st)

	original := st.Links
	if msg, err := SetLinkPaused(st, "a", "b", true); err != nil || !strings.Contains(msg, "a->b") {
		t.Fatalf("pause: %q, %v", msg, err)
	}

	if !st.Links[0].Paused || st.Links[1].Paused || original[0].Paused {
		t.Fatal("pause must affect only the selected link in the new state")
	}

	if _, err := RuleAdd(st, "a", "split", RuleInput{Domains: []string{"example.org"}, Action: "link:b"}); err == nil {
		t.Fatal("accepted a named rule to a paused exit")
	}

	if _, err := SetLinkPaused(st, "b", "a", true); err == nil {
		t.Fatal("accepted a missing reverse link")
	}

	if _, err := SetLinkPaused(st, "a", "b", false); err != nil {
		t.Fatal(err)
	}

	if exitSnapshot(t, st) != before {
		t.Fatal("pause/resume changed the configuration")
	}
}

func TestPauseRejectsDependencies(t *testing.T) {
	for _, dep := range []string{"last", "fixed", "priority", "all", "split", "full"} {
		t.Run(dep, func(t *testing.T) {
			st := twoExits(t)

			switch dep {
			case "last":
				st.Links[1].Paused = true
			case "fixed", "priority":
				if _, err := ExitPolicySet(st, "a", dep, "b"); err != nil {
					t.Fatal(err)
				}
			default:
				if _, err := RuleAdd(st, "a", dep, RuleInput{Domains: []string{"example.org"}, Action: "link:b"}); err != nil {
					t.Fatal(err)
				}
			}

			before := exitSnapshot(t, st)
			if _, err := SetLinkPaused(st, "a", "b", true); err == nil || exitSnapshot(t, st) != before {
				t.Fatal("pause must fail without rerouting")
			}
		})
	}
}

func TestPreferredExit(t *testing.T) {
	st := twoExits(t)
	st.Links[1].Paused = true

	st.Hosts["unlinked"] = st.Hosts["b"]
	for _, policy := range []string{"priority", "fixed"} {
		if _, err := ExitPolicySet(st, "a", policy, "b"); err != nil {
			t.Fatal(err)
		}

		for _, target := range []string{"", "unlinked", "c"} {
			if _, err := ExitPolicySet(st, "a", policy, target); err == nil {
				t.Errorf("accepted %s to %q", policy, target)
			}

			if exit := st.Routing["a"].Exit; exit.Policy != policy || exit.Prefer != "b" {
				t.Fatalf("unexpected exit: %+v", exit)
			}
		}
	}

	h := st.Hosts["a"]
	h.Engine = "xray"

	st.Hosts["a"] = h
	if _, err := ExitPolicySet(st, "a", "priority", "b"); err == nil {
		t.Fatal("xray accepted priority")
	}
}
