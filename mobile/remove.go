package mobile

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/danilrwx/vpnctl-go/internal/ops"
	"github.com/danilrwx/vpnctl-go/internal/state"
)

// RemoveHost removes a host and all its links from the estate, not the server.
func (a *App) RemoveHost(name string) (string, error) {
	next := *a.st

	msg, err := ops.HostRemoveCascade(&next, name)
	if err != nil {
		return "", err
	}

	return a.saveRemoval(&next, msg, name)
}

// RemoveLink removes one directed link and its credentials, leaving both hosts.
func (a *App) RemoveLink(from, to string) (string, error) {
	next := *a.st

	msg, err := ops.LinkRemove(&next, from, to)
	if err != nil {
		return "", err
	}

	return a.saveRemoval(&next, msg, "")
}

func (a *App) saveRemoval(next *state.State, msg, host string) (string, error) {
	files := []string{"links.yaml", "secrets.age.yaml"}

	var route string
	if host != "" {
		route = filepath.Join("routing", host+".yaml")
		files = append(files, "hosts.yaml", "protocols.yaml", route)
	}

	err := a.persistFiles(files, func() error {
		if host != "" {
			if err := state.SaveHosts(a.dir, next.Hosts); err != nil {
				return err
			}

			if err := state.SaveInbounds(a.dir, next.Inbounds); err != nil {
				return err
			}

			if err := os.Remove(filepath.Join(a.dir, route)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}

		if err := state.SaveLinks(a.dir, next.Links); err != nil {
			return err
		}

		if err := state.SaveSecrets(a.dir, next.Secrets); err != nil {
			return err
		}

		if a.repo != nil {
			return a.repo.Commit(msg)
		}

		return nil
	})
	if err != nil {
		return "", err
	}

	a.st = next

	return msg, nil
}
