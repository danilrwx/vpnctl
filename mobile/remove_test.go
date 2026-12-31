package mobile

import (
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/danilrwx/vpnctl-go/internal/state"
)

func removalFixture(t *testing.T) *App {
	t.Helper()

	a := openFixture(t)
	if _, err := a.AddHost("extra", "exit", "root@203.0.113.9", "", "", "", "", false); err != nil {
		t.Fatal(err)
	}

	if _, err := a.AddLink("ru-msk-1", "extra", "reality", "reality", "auto"); err != nil {
		t.Fatal(err)
	}

	return a
}

func TestRemovalPersists(t *testing.T) {
	for _, kind := range []string{"host", "link"} {
		t.Run(kind, func(t *testing.T) {
			a := removalFixture(t)

			var (
				msg string
				err error
			)
			if kind == "host" {
				msg, err = a.RemoveHost("extra")
			} else {
				msg, err = a.RemoveLink("ru-msk-1", "extra")
			}

			if err != nil || !strings.Contains(msg, "extra") {
				t.Fatalf("remove: %q, %v", msg, err)
			}

			reloaded, err := state.Load(a.dir)
			if err != nil {
				t.Fatal(err)
			}

			keepHost := kind == "link"

			for _, st := range []*state.State{a.st, reloaded} {
				_, host := st.Hosts["extra"]
				_, inbound := st.Inbounds["extra"]

				_, keys := st.Secrets.Hosts["extra"]
				if host != keepHost || inbound != keepHost || keys != keepHost {
					t.Fatal("unexpected host, inbound or credentials after removal")
				}

				if len(st.Links) != 1 || st.Links[0].Key() != "ru-msk-1->fi-hel-1" || len(st.Secrets.Links) != 1 || st.Secrets.Links[st.Links[0].Key()].Reality == nil {
					t.Fatal("expected only the original link and its credentials")
				}
			}

			_, err = os.Stat(filepath.Join(a.dir, "routing", "extra.yaml"))
			if (keepHost && err != nil) || (!keepHost && !errors.Is(err, os.ErrNotExist)) {
				t.Fatalf("unexpected routing file status: %v", err)
			}
		})
	}
}

func TestRemovalFailureIsAtomic(t *testing.T) {
	for _, kind := range []string{"host", "link"} {
		for _, failure := range []string{"exit.prefer", "read age key"} {
			t.Run(kind+"/"+failure, func(t *testing.T) {
				a := removalFixture(t)

				target := "fi-hel-1"
				if failure == "read age key" {
					target = "extra"

					t.Setenv("VPNCTL_AGE_KEY", filepath.Join(t.TempDir(), "missing"))
				}

				before := diskFiles(t, a.dir)

				memory, err := json.Marshal(a.st)
				if err != nil {
					t.Fatal(err)
				}

				if kind == "host" {
					_, err = a.RemoveHost(target)
				} else {
					_, err = a.RemoveLink("ru-msk-1", target)
				}

				if err == nil || !strings.Contains(err.Error(), failure) {
					t.Fatalf("expected %s, got %v", failure, err)
				}

				after, err := json.Marshal(a.st)
				if err != nil || string(memory) != string(after) || !maps.Equal(before, diskFiles(t, a.dir)) {
					t.Fatal("failed removal changed memory or files")
				}
			})
		}
	}
}
