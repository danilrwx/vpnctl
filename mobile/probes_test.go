package mobile

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/danilrwx/vpnctl-go/internal/plan"
	"github.com/danilrwx/vpnctl-go/internal/state"
)

func TestProbeBatchIsIndependent(t *testing.T) {
	a := openFixture(t)
	if err := state.SaveSecrets(a.dir, a.st.Secrets); err != nil {
		t.Fatal(err)
	}

	b, err := a.PrepareProbes()
	if err != nil {
		t.Fatal(err)
	}

	delete(a.st.Hosts, "fi-hel-1")

	if _, ok := b.st.Hosts["fi-hel-1"]; !ok {
		t.Fatal("batch reads live hosts")
	}

	if _, err := b.Probe("unknown"); err == nil {
		t.Fatal("accepted unknown host")
	}

	blocked, release := make(chan struct{}), make(chan struct{})
	defer close(release)

	b.prober = func(host string, _ []string) (plan.Probe, error) {
		if host == "fi-hel-1" {
			close(blocked)
			<-release

			return plan.Probe{}, errors.New("offline")
		}

		return plan.Probe{Bootstrapped: true}, nil
	}
	go func() { _, _ = b.Probe("fi-hel-1") }()

	select {
	case <-blocked:
	case <-time.After(2 * time.Second):
		t.Fatal("no probe")
	}

	done := make(chan string, 1)

	go func() { data, _ := b.Probe("ru-msk-1"); done <- data }()

	select {
	case raw := <-done:
		var hosts plan.JSON
		if err := json.Unmarshal([]byte(raw), &hosts); err != nil || len(hosts) != 1 || hosts[0].Name != "ru-msk-1" || !hosts[0].Bootstrapped {
			t.Fatalf("unexpected probe: %s", raw)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("blocked by sibling")
	}
}
