package validate

import (
	"fmt"

	"github.com/danilrwx/vpnctl-go/internal/state"
)

// ExitPolicy checks the proposed policy without changing the routing table.
func ExitPolicy(st *state.State, host string, exit state.ExitPolicy) error {
	h := st.Hosts[host]
	// An omitted engine defaults to sing-box.
	if exit.Policy == "priority" && (h.Role != state.Entry || (h.Engine != "" && h.Engine != "sing-box")) {
		return fmt.Errorf("exit.policy priority requires a sing-box entry")
	}

	required := exit.Policy == "fixed" || exit.Policy == "priority"
	if exit.Prefer == "" {
		if required {
			return fmt.Errorf("exit.policy %s requires prefer", exit.Policy)
		}

		return nil
	}

	l, ok := st.Link(host, exit.Prefer)
	if !ok {
		return fmt.Errorf("exit.prefer «%s» but there is no link %s->%s", exit.Prefer, host, exit.Prefer)
	}

	if required && st.Hosts[exit.Prefer].Role != state.Exit {
		return fmt.Errorf("host %q is not an exit", exit.Prefer)
	}

	if required && l.Paused {
		return fmt.Errorf("exit.prefer «%s» but link %s is paused", exit.Prefer, l.Key())
	}

	return nil
}

// ExitRouting checks exit selection independently of credentials and transports.
// A direct-only entry is valid, but pausing links must not turn it into one.
func ExitRouting(st *state.State, host string) []string {
	var (
		errs           []string
		paused, usable bool
	)

	for _, l := range st.Links {
		if l.From != host {
			continue
		}

		target := st.Hosts[l.To]
		if l.Paused {
			paused = true
		} else if target.Role == state.Exit && !target.Retiring {
			usable = true
		}
	}

	if paused && st.Hosts[host].Role == state.Entry && !usable {
		errs = append(errs, fmt.Sprintf("host %q: cannot pause the last usable exit", host))
	}

	r := st.Routing[host]
	if err := ExitPolicy(st, host, r.Exit); err != nil {
		errs = append(errs, fmt.Sprintf("routing/%s.yaml: %v", host, err))
	}

	for _, g := range ruleGroups(r.Groups) {
		for i, rule := range g.rules {
			if err := RuleAction(st, host, rule.Action); err != nil {
				errs = append(errs, fmt.Sprintf("routing/%s.yaml: %s #%d: %v", host, g.name, i+1, err))
			}
		}
	}

	return errs
}

type ruleGroup struct {
	name  string
	rules []state.Rule
}

func ruleGroups(g state.Groups) []ruleGroup {
	return []ruleGroup{{"all", g.All}, {"split", g.Split}, {"full", g.Full}}
}

// RuleAction rejects a named route that cannot use its requested link.
func RuleAction(st *state.State, host string, action state.Action) error {
	if action.Kind != state.ActionLink || action.IsAuto() {
		return nil
	}

	l, ok := st.Link(host, action.Link)
	if !ok {
		return fmt.Errorf("there is no link %s->%s", host, action.Link)
	}

	if l.Paused {
		return fmt.Errorf("link %s is paused", l.Key())
	}

	return nil
}
