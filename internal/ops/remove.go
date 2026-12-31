package ops

import (
	"fmt"
	"maps"
	"strings"

	"github.com/danilrwx/vpnctl-go/internal/state"
	"github.com/danilrwx/vpnctl-go/internal/validate"
)

// HostRemoveCascade also removes incoming and outgoing links. Unlike HostRemove,
// it requires the caller to persist links.yaml along with the host files.
func HostRemoveCascade(st *state.State, name string) (string, error) {
	if name == "" || strings.ContainsAny(name, `/\`) {
		return "", fmt.Errorf("invalid host name %q", name)
	}

	next := withoutLinks(st, func(l state.Link) bool { return l.From == name || l.To == name })
	next.Hosts = maps.Clone(st.Hosts)
	next.Inbounds = maps.Clone(st.Inbounds)
	next.Routing = maps.Clone(st.Routing)
	next.Secrets.Hosts = maps.Clone(st.Secrets.Hosts)

	msg, err := HostRemove(&next, name)
	if err != nil {
		return "", err
	}

	return acceptRemoval(st, next, msg)
}

// LinkRemove drops only the specified direction and its key material.
func LinkRemove(st *state.State, from, to string) (string, error) {
	if _, ok := st.Link(from, to); !ok {
		return "", fmt.Errorf("there is no link %s->%s", from, to)
	}

	next := withoutLinks(st, func(l state.Link) bool { return l.From == from && l.To == to })

	return acceptRemoval(st, next, fmt.Sprintf("links: - %s->%s", from, to))
}

// Copy on write: neither a rejected removal nor a failed save should change
// the original state's maps or the backing array of its links.
func withoutLinks(st *state.State, remove func(state.Link) bool) state.State {
	next := *st
	next.Links = make([]state.Link, 0, len(st.Links))

	next.Secrets.Links = maps.Clone(st.Secrets.Links)
	for _, l := range st.Links {
		if remove(l) {
			delete(next.Secrets.Links, l.Key())
		} else {
			next.Links = append(next.Links, l)
		}
	}

	return next
}

// Do not silently redirect users, jump hosts or explicit routing rules.
func acceptRemoval(st *state.State, next state.State, msg string) (string, error) {
	if errs := validate.State(&next); len(errs) > 0 {
		return "", fmt.Errorf("invalid state: %s", errs[0])
	}
	// With no exit the renderer sends traffic directly from the entry.
	// Never make that privacy-sensitive change as a side effect of deletion.
	for name, h := range next.Hosts {
		if h.Role == state.Entry && !h.Retiring && st.LinksFrom(name) > 0 && next.LinksFrom(name) == 0 {
			return "", fmt.Errorf("cannot remove the last exit of %s: add another link first", name)
		}
	}

	*st = next

	return msg, nil
}
