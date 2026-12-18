// Copyright (c) 2026
//
// SPDX-License-Identifier: Apache-2.0
//

package virtcontainers

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
)

// renumberGate lets one guest network renumber run at a time for a sandbox.
//
// After a live migration or a restore the renumber is requested from more
// than one place: the background retry loop the runtime starts itself, and an
// explicit request from whatever drives the migration. Sent side by side they
// make the guest reconfigure its interface twice in a row, and the second
// pass has been seen to leave the in-guest agent unable to answer anything.
//
// A caller that arrives while a renumber is in flight waits for it. If that
// renumber succeeds, the waiting caller returns its result instead of sending
// the same request again. The zero value is ready to use.
type renumberGate struct {
	init sync.Once
	sem  chan struct{}
	// done counts renumbers that completed without error.
	done atomic.Uint64
	// asyncActive is set while the background retry loop is running.
	asyncActive atomic.Bool
}

// run calls fn unless a renumber that was already in flight when run was
// entered completes successfully first. It returns joined=true in that case.
// The wait for the in-flight renumber ends when ctx does.
func (g *renumberGate) run(ctx context.Context, fn func(context.Context) error) (joined bool, err error) {
	g.init.Do(func() { g.sem = make(chan struct{}, 1) })

	seen := g.done.Load()
	select {
	case g.sem <- struct{}{}:
	case <-ctx.Done():
		return false, fmt.Errorf("waiting for the guest renumber already in flight: %w", ctx.Err())
	}
	defer func() { <-g.sem }()

	if g.done.Load() != seen {
		return true, nil
	}
	if err := fn(ctx); err != nil {
		return false, err
	}
	g.done.Add(1)
	return false, nil
}

// startAsync reports whether the caller may start the background retry loop,
// and marks it running if so. The caller must call asyncDone when it ends.
func (g *renumberGate) startAsync() bool {
	return g.asyncActive.CompareAndSwap(false, true)
}

func (g *renumberGate) asyncDone() {
	g.asyncActive.Store(false)
}
