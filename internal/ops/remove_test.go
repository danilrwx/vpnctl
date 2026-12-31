package ops

import (
	"strings"
	"testing"

	"github.com/danilrwx/vpnctl-go/internal/state"
)

func TestHostRemoveCascade(t *testing.T) {
	st := fixture(t)
	st.Hosts["c"] = st.Hosts["b"]
	st.Inbounds["c"] = st.Inbounds["b"]
	st.Links = append(st.Links,
		state.Link{From: "a", To: "c", Protocols: []string{"reality"}},
		state.Link{From: "b", To: "c", Protocols: []string{"reality"}})
	st.FillStubSecrets()

	if _, err := HostRemoveCascade(st, "b"); err != nil {
		t.Fatal(err)
	}

	if len(st.Links) != 1 || st.Links[0].Key() != "a->c" || len(st.Secrets.Links) != 1 || st.Secrets.Links["a->c"].Reality == nil {
		t.Fatal("expected only the unrelated link and its credentials")
	}

	if _, ok := st.Routing["b"]; ok {
		t.Fatal("removed host still has routing")
	}

	if _, err := HostRemoveCascade(st, "b"); err == nil {
		t.Fatal("removed a missing host")
	}
}

func TestLinkRemoveDirected(t *testing.T) {
	st := fixture(t)
	st.Links = append(st.Links, state.Link{From: "b", To: "a", Protocols: []string{"reality"}})
	st.FillStubSecrets()

	if _, err := LinkRemove(st, "b", "a"); err != nil {
		t.Fatal(err)
	}

	if _, err := LinkRemove(st, "b", "a"); err == nil {
		t.Fatal("removed a missing link")
	}

	if len(st.Links) != 1 || st.Links[0].Key() != "a->b" || len(st.Secrets.Links) != 1 || st.Secrets.Links["a->b"].Reality == nil {
		t.Fatal("expected only the reverse link and its credentials")
	}
}

func TestRemovalDoesNotSwitchToDirect(t *testing.T) {
	st := fixture(t)
	if _, err := LinkRemove(st, "a", "b"); err == nil || !strings.Contains(err.Error(), "last exit") {
		t.Fatal(err)
	}

	if _, err := HostRemoveCascade(st, "b"); err == nil || !strings.Contains(err.Error(), "last exit") {
		t.Fatal(err)
	}

	if len(st.Links) != 1 || len(st.Hosts) != 2 {
		t.Fatal("rejected removal changed state")
	}
}

func TestHostRemoveCascadeDependencies(t *testing.T) {
	for _, dep := range []string{"user", "via", "alerts", "routing"} {
		t.Run(dep, func(t *testing.T) {
			st := fixture(t)
			target := "b"

			switch dep {
			case "user":
				target = "a"
			case "via":
				h := st.Hosts["a"]
				h.Via = "b"
				st.Hosts["a"] = h
			case "alerts":
				st.Alerts.Serve = "b"
			case "routing":
				st.Routing["a"] = state.Routing{Groups: state.Groups{Full: []state.Rule{{Action: state.Action{Kind: state.ActionLink, Link: "b"}}}}}
			}

			if _, err := HostRemoveCascade(st, target); err == nil || !strings.Contains(err.Error(), dep) {
				t.Fatalf("expected %s dependency, got %v", dep, err)
			}

			if len(st.Hosts) != 2 || len(st.Secrets.Hosts) != 2 || len(st.Links) != 1 || len(st.Secrets.Links) != 1 {
				t.Fatal("failed removal changed state")
			}
		})
	}
}
