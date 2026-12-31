package mobile

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/danilrwx/vpnctl-go/internal/plan"
	"github.com/danilrwx/vpnctl-go/internal/render"
	"github.com/danilrwx/vpnctl-go/internal/state"
	"github.com/danilrwx/vpnctl-go/internal/validate"
)

// ProbeBatch owns a read-only snapshot. A slow SSH request must not keep
// reading the maps the operator is editing on another screen.
type ProbeBatch struct {
	st       *state.State
	rendered render.Rendered
	at       time.Time
	prober   plan.Prober
}

// PrepareProbes validates and renders once for all the host cards.
func (a *App) PrepareProbes() (*ProbeBatch, error) {
	st, err := state.Load(a.dir)
	if err != nil {
		return nil, err
	}

	if errs := validate.State(st); len(errs) > 0 {
		return nil, fmt.Errorf("invalid state: %s", errs[0])
	}

	at := time.Now().UTC()

	rendered, err := render.Check(st, at)
	if err != nil {
		return nil, err
	}

	b := &ProbeBatch{st: st, rendered: rendered, at: at}
	if signer != nil {
		b.prober = func(host string, paths []string) (plan.Probe, error) { return agentProbe(st, host, paths) }
	}

	return b, nil
}

// Probe returns the same JSON array as Plan, for one host only.
func (b *ProbeBatch) Probe(host string) (string, error) {
	files, ok := b.rendered[host]
	if !ok {
		return "", fmt.Errorf("unknown host %q", host)
	}

	plans, err := plan.PlanWith(b.st, render.Rendered{host: files}, b.at, b.prober)
	if err != nil {
		return "", err
	}

	data, err := json.Marshal(plan.JSONOf(plans))

	return string(data), err
}
