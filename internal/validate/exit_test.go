package validate

import (
	"strings"
	"testing"

	"github.com/danilrwx/vpnctl-go/internal/state"
)

func TestPriorityExit(t *testing.T) {
	const entry = "ru-msk-1"

	st := loadFixture(t)
	r := st.Routing[entry]
	r.Exit.Policy = "priority"

	st.Routing[entry] = r
	if errs := State(st); len(errs) != 0 {
		t.Fatal(errs)
	}

	for _, tc := range []struct {
		role                 state.Role
		engine, prefer, want string
	}{
		{state.Entry, "sing-box", "", "priority requires prefer"},
		{state.Entry, "sing-box", "missing", "there is no link"},
		{state.Entry, "xray", "fi-hel-1", "priority requires a sing-box entry"},
		{state.Exit, "sing-box", "fi-hel-1", "priority requires a sing-box entry"},
	} {
		h := st.Hosts[entry]
		h.Role, h.Engine = tc.role, tc.engine
		st.Hosts[entry] = h
		r.Exit.Prefer = tc.prefer

		st.Routing[entry] = r
		if got := strings.Join(State(st), "\n"); !strings.Contains(got, tc.want) {
			t.Errorf("%+v: got %s", tc, got)
		}
	}
}

func TestPausedExit(t *testing.T) {
	const entry = "ru-msk-1"

	st := loadFixture(t)

	st.Links[0].Paused = true
	for _, policy := range []string{"fixed", "priority"} {
		r := st.Routing[entry]
		r.Exit.Policy = policy
		st.Routing[entry] = r

		got := strings.Join(State(st), "\n")
		for _, want := range []string{"last usable exit", "exit.prefer «fi-hel-1» but link ru-msk-1->fi-hel-1 is paused", "split #3: link ru-msk-1->fi-hel-1 is paused"} {
			if !strings.Contains(got, want) {
				t.Errorf("%s: missing %q in %s", policy, want, got)
			}
		}
	}

	delete(st.Routing, entry)

	if got := strings.Join(State(st), "\n"); !strings.Contains(got, "last usable exit") {
		t.Errorf("missing last exit check without routing: %s", got)
	}

	st.Links = nil
	if errs := State(st); len(errs) != 0 {
		t.Fatalf("direct-only entry: %v", errs)
	}
}

func TestPausedBackup(t *testing.T) {
	st := loadFixture(t)
	st.Hosts["backup"] = st.Hosts["fi-hel-1"]
	st.Inbounds["backup"] = st.Inbounds["fi-hel-1"]
	st.Secrets.Hosts["backup"] = st.Secrets.Hosts["fi-hel-1"]
	backup := state.Link{From: "ru-msk-1", To: "backup", Protocols: []string{"reality"}, Paused: true}
	st.Links = append(st.Links, backup)

	st.Secrets.Links[backup.Key()] = st.Secrets.Links[st.Links[0].Key()]
	if errs := State(st); len(errs) != 0 {
		t.Fatal(errs)
	}

	delete(st.Secrets.Links, backup.Key())

	if got := strings.Join(State(st), "\n"); !strings.Contains(got, "no reality keys") {
		t.Fatalf("paused links still need keys: %s", got)
	}
}
