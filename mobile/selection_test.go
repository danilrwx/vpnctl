package mobile

import (
	"encoding/json"
	"maps"
	"strings"
	"testing"

	"github.com/danilrwx/vpnctl-go/internal/state"
)

func TestExitSelectionAndMaintenance(t *testing.T) {
	a := removalFixture(t)

	const entry = "ru-msk-1"
	if _, err := a.SetExit(entry, "priority", "fi-hel-1"); err != nil {
		t.Fatal(err)
	}

	if _, err := a.SetLinkPaused(entry, "extra", true); err != nil {
		t.Fatal(err)
	}

	st, err := state.Load(a.dir)
	if err != nil {
		t.Fatal(err)
	}

	l, ok := st.Link(entry, "extra")
	if !ok || !l.Paused || st.Routing[entry].Exit.Policy != "priority" || st.Secrets.Links[l.Key()].Reality == nil {
		t.Fatal("maintenance lost state")
	}

	var links []HostLink
	if err := json.Unmarshal([]byte(a.HostLinks()), &links); err != nil {
		t.Fatal(err)
	}

	if len(links) != 2 || !links[0].Paused || !links[1].PrioritySupported || !links[1].Preferred || links[1].ExitPolicy != "priority" || !strings.Contains(a.Routing(), "priority · prefer fi-hel-1") {
		t.Fatal("missing phone selection metadata")
	}

	before := diskFiles(t, a.dir)
	if _, err := a.SetExit(entry, "fixed", "extra"); err == nil {
		t.Fatal("selected a paused link")
	}

	if _, err := a.SetLinkPaused(entry, "fi-hel-1", true); err == nil {
		t.Fatal("paused last exit")
	}

	if !maps.Equal(before, diskFiles(t, a.dir)) || a.st.Routing[entry].Exit.Policy != "priority" {
		t.Fatal("invalid change mutated state")
	}

	if _, err := a.SetLinkPaused(entry, "extra", false); err != nil {
		t.Fatal(err)
	}

	if _, err := a.SetExit(entry, "auto", ""); err != nil {
		t.Fatal(err)
	}
}
