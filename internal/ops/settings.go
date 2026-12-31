package ops

import (
	"fmt"
	"net"
	"strings"

	"github.com/danilrwx/vpnctl-go/internal/secrets"
	"github.com/danilrwx/vpnctl-go/internal/state"
	"github.com/danilrwx/vpnctl-go/internal/validate"
)

// setNames are the inbounds the renderer knows how to write; a typo here would
// produce a file nobody reads.
var inboundNames = map[string]bool{"reality": true, "ws": true, "hy2": true, "awg": true, "wg": true, "mtg": true}

// SetInfo is one address set as the editor shows it.
type SetInfo struct {
	Name    string
	Geosite []string
	GeoIP   []string
	Domains []string
	IPs     []string
}

// Sets returns the address sets sorted by name.
func Sets(st *state.State) []SetInfo {
	out := make([]SetInfo, 0, len(st.Sets))

	for name, s := range st.Sets {
		out = append(out, SetInfo{Name: name, Geosite: s.Geosite, GeoIP: s.GeoIP, Domains: s.Domains, IPs: s.IPs})
	}

	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].Name < out[j-1].Name; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}

	return out
}

// SetEntries replaces the operator's own domains and addresses in a set. The
// geosite and geoip names stay: they come from the pinned geodata, not from the
// phone, and a set without its category is a different rule.
func SetEntries(st *state.State, name string, domains, ips []string) (string, error) {
	s, ok := st.Sets[name]
	if !ok {
		return "", fmt.Errorf("set %q is not described", name)
	}

	for _, d := range domains {
		if !domainOK(d) {
			return "", fmt.Errorf("domain %q is not a name", d)
		}
	}

	for _, ip := range ips {
		if net.ParseIP(strings.SplitN(ip, "/", 2)[0]) == nil {
			return "", fmt.Errorf("address %q is not an IP", ip)
		}
	}

	s.Domains = domains
	s.IPs = ips
	st.Sets[name] = s

	return fmt.Sprintf("sets: %s: %d domains, %d addresses", name, len(domains), len(ips)), nil
}

func domainOK(d string) bool {
	if d == "" || strings.ContainsAny(d, " \t/") {
		return false
	}

	for _, c := range d {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '.' && c != '-' && c != '*' {
			return false
		}
	}

	return strings.Contains(d, ".")
}

// InboundSet creates or edits one inbound of a host. Port is required for a new
// one; path and sni are only written when given, because reality has one and ws
// the other.
func InboundSet(st *state.State, host, name string, port int, path, sni string) (string, error) {
	if _, ok := st.Hosts[host]; !ok {
		return "", fmt.Errorf("host %q is not described", host)
	}

	if !inboundNames[name] {
		return "", fmt.Errorf("inbound %q: expected reality, ws, hy2, awg, wg or mtg", name)
	}

	h := st.Hosts[host]
	if name == "wg" && (h.Role != state.Entry || h.Engine == "xray") {
		return "", fmt.Errorf("host %q: WireGuard requires a sing-box entry", host)
	}

	if h.Engine == "xray" && (name == "hy2" || (name == "awg" && h.Role == state.Entry)) {
		return "", fmt.Errorf("host %q: engine xray does not support inbound %s", host, name)
	}

	inb, ok := st.Inbounds[host]
	if !ok {
		inb = map[string]state.Inbound{}
	}

	i := inb[name]

	if port == 0 {
		if i.Port == 0 {
			return "", fmt.Errorf("inbound %s/%s: a port is required", host, name)
		}
	} else {
		if port < 1 || port > 65535 {
			return "", fmt.Errorf("port %d: expected 1-65535", port)
		}

		i.Port = port
	}

	if path != "" {
		if !strings.HasPrefix(path, "/") {
			return "", fmt.Errorf("path %q: expected a leading slash", path)
		}

		i.Path = path
	}

	if sni != "" {
		i.SNI = sni
	}

	if name == "awg" {
		hs := st.Secrets.Hosts[host]
		if hs.AWG == nil {
			priv, pub, err := secrets.AWGKeys()
			if err != nil {
				return "", err
			}

			hs.AWG = &state.KeyPair{Private: priv, Public: pub}
		}

		if h.Role == state.Entry {
			subnets := state.Subnets{}
			if i.Subnets != nil {
				subnets = *i.Subnets
			}

			if subnets.Split == "" {
				subnets.Split = "10.8.1.0/24"
			}

			if subnets.Full == "" {
				subnets.Full = "10.8.2.0/24"
			}

			i.Subnets = &subnets
		}

		if st.Secrets.Hosts == nil {
			st.Secrets.Hosts = map[string]state.HostSecrets{}
		}

		st.Secrets.Hosts[host] = hs
	}

	if name == "wg" {
		hs := st.Secrets.Hosts[host]
		if hs.WG == nil {
			priv, pub, err := secrets.AWGKeys()
			if err != nil {
				return "", err
			}

			hs.WG = &state.KeyPair{Private: priv, Public: pub}
		}

		if i.Subnets == nil {
			i.Subnets = &state.Subnets{Split: "10.19.1.0/24", Full: "10.19.2.0/24"}
		}

		if st.Secrets.Hosts == nil {
			st.Secrets.Hosts = map[string]state.HostSecrets{}
		}

		st.Secrets.Hosts[host] = hs
	}

	inb[name] = i

	if st.Inbounds == nil {
		st.Inbounds = map[string]map[string]state.Inbound{}
	}

	st.Inbounds[host] = inb

	return fmt.Sprintf("inbounds: %s/%s: port %d", host, name, i.Port), nil
}

// ExitPolicySet is how a host picks its exit: automatic, fixed or preferred with fallback.
// The empty policy is the automatic one the renderer already understands.
func ExitPolicySet(st *state.State, host, policy, prefer string) (string, error) {
	r, ok := st.Routing[host]
	if !ok {
		return "", fmt.Errorf("host %q has no routing", host)
	}

	switch policy {
	case "", "auto":
		r.Exit.Policy = ""
		r.Exit.Prefer = ""
	case "fixed", "priority":
		r.Exit.Policy = policy
		r.Exit.Prefer = prefer
	default:
		return "", fmt.Errorf("policy %q: expected auto, fixed or priority", policy)
	}

	if err := validate.ExitPolicy(st, host, r.Exit); err != nil {
		return "", err
	}

	st.Routing[host] = r

	if r.Exit.Policy == "priority" {
		return fmt.Sprintf("routing: %s: exit priority %s", host, prefer), nil
	}

	if r.Exit.Policy == "fixed" {
		return fmt.Sprintf("routing: %s: exit fixed to %s", host, prefer), nil
	}

	return fmt.Sprintf("routing: %s: exit auto", host), nil
}
