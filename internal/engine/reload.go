package engine

import (
	"context"
	"fmt"

	"github.com/zekurio/bridgerr/internal/config"
	"github.com/zekurio/bridgerr/internal/connector"
	"github.com/zekurio/bridgerr/internal/sandbox"
)

// loadService binds a configured service to its connections and keys and
// loads its script. Problems end up in LoadErr.
func (e *Engine) loadService(ctx context.Context, sc *config.Service) *Service {
	svc := &Service{Cfg: sc, Conns: map[string]connector.Connector{}}
	for _, b := range sc.Connections {
		c, ok := e.conns.Get(b.Connection)
		if !ok {
			svc.LoadErr = fmt.Errorf("connection %q is not available", b.Connection)
			continue
		}
		svc.Conns[b.Alias] = c
	}
	keys, err := sc.KeyMaterial()
	if err != nil {
		svc.LoadErr = err
	}
	svc.Keys = keys
	if svc.LoadErr != nil {
		return svc
	}
	a, err := e.rt.LoadAdapter(ctx, sc.ScriptPath)
	if err != nil {
		svc.LoadErr = err
		return svc
	}
	missing, _ := CheckRequires(e.cfg, sc, a)
	if problems := append(CheckPolicy(sc, a), missing...); len(problems) > 0 {
		svc.LoadErr = &sandbox.LoadError{Path: sc.ScriptPath, Problems: problems}
		return svc
	}
	svc.Adapter = a
	return svc
}

// Reload reads a service's script again. When the new version does not load,
// the one that is running stays in place and the error is returned: a typo in
// a script must not take a working service down. Operations that already
// started finish with the version they started with.
//
// changed is false when the script is the one already running.
func (e *Engine) Reload(ctx context.Context, actor Actor, id string) (changed bool, err error) {
	cur := e.Service(id)
	if cur == nil {
		return false, opErr(CodeNotFound, "Unknown service.")
	}
	next := e.loadService(ctx, cur.Cfg)
	if next.LoadErr == nil && cur.Adapter != nil && next.Adapter.Source == cur.Adapter.Source {
		return false, nil
	}
	if next.LoadErr != nil {
		msg := "the script did not load"
		if cur.Adapter != nil {
			msg += "; the previous version stays in use"
		} else {
			// Nothing is running, so the newest reason is the useful one.
			e.setService(next)
		}
		e.Audit(ctx, actor, "", id, "adapter.reload", "error", msg+": "+next.LoadErr.Error(), 0, nil)
		return false, next.LoadErr
	}
	e.setService(next)
	e.Audit(ctx, actor, "", id, "adapter.reload", "ok", "", 0, nil)
	return true, nil
}

func (e *Engine) setService(svc *Service) {
	e.servicesMu.Lock()
	defer e.servicesMu.Unlock()
	e.services[svc.Cfg.ID] = svc
}
