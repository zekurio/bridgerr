package devmode

import (
	"bytes"
	"context"
	"os"
	"time"

	"github.com/zekurio/bridgerr/internal/engine"
)

// watchInterval is how often scripts are compared with what runs. Polling
// works on every filesystem and needs no dependency.
const watchInterval = 400 * time.Millisecond

// watch reloads a service when its script changes. The returned channel is
// closed once the watcher has stopped.
func (p *playground) watch(ctx context.Context) <-chan struct{} {
	done := make(chan struct{})
	last := map[string][]byte{}
	for _, svc := range p.srv.Engine.Services() {
		last[svc.Cfg.ID], _ = os.ReadFile(svc.Cfg.ScriptPath)
		if svc.LoadErr != nil {
			p.Log.Error("script does not load", "service", svc.Cfg.ID, "script", svc.Cfg.ScriptPath, "problem", svc.LoadErr)
		}
	}
	go func() {
		defer close(done)
		tick := time.NewTicker(watchInterval)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			for _, svc := range p.srv.Engine.Services() {
				id, path := svc.Cfg.ID, svc.Cfg.ScriptPath
				src, err := os.ReadFile(path)
				if err != nil || len(src) == 0 || bytes.Equal(src, last[id]) {
					// Editors replace files: a missing or empty one is
					// usually half a save, so wait for the next look.
					continue
				}
				last[id] = src
				switch changed, err := p.srv.Engine.Reload(ctx, engine.System, id); {
				case err != nil:
					p.Log.Error("script not reloaded, the previous version stays in use", "service", id, "script", path, "problem", err)
				case changed:
					p.Log.Info("script reloaded", "service", id, "script", path)
				}
			}
		}
	}()
	return done
}
