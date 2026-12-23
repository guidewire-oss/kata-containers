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

	pbTypes "github.com/kata-containers/kata-containers/src/runtime/virtcontainers/pkg/agent/protocols"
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
	mu sync.Mutex
	// cur is the renumber in flight, nil when there is none.
	cur *renumberCall
	// waiting counts callers blocked on the renumber in flight.
	waiting atomic.Int32
	// asyncActive is set while the background retry loop is running.
	asyncActive atomic.Bool
}

// renumberCall is one renumber in flight. err is set before done is closed.
type renumberCall struct {
	done chan struct{}
	err  error
}

// run calls fn unless a renumber is already in flight, in which case it
// waits for that one: if it succeeds run returns joined=true without calling
// fn, and if it fails run tries again. A caller whose ctx has ended never
// starts fn, and its wait for the renumber in flight ends when ctx does.
func (g *renumberGate) run(ctx context.Context, fn func(context.Context) error) (joined bool, err error) {
	for {
		if err := ctx.Err(); err != nil {
			return false, fmt.Errorf("waiting for the guest renumber already in flight: %w", err)
		}

		g.mu.Lock()
		c := g.cur
		if c == nil {
			c = &renumberCall{done: make(chan struct{})}
			g.cur = c
			g.mu.Unlock()

			c.err = fn(ctx)

			// Clearing cur and publishing the result happen together, so a
			// caller either joins this run or finds no run in flight.
			g.mu.Lock()
			g.cur = nil
			close(c.done)
			g.mu.Unlock()
			return false, c.err
		}
		g.mu.Unlock()

		g.waiting.Add(1)
		select {
		case <-c.done:
			g.waiting.Add(-1)
			if c.err == nil {
				return true, nil
			}
		case <-ctx.Done():
			g.waiting.Add(-1)
			return false, fmt.Errorf("waiting for the guest renumber already in flight: %w", ctx.Err())
		}
	}
}

// inFlight reports whether a renumber is running right now.
func (g *renumberGate) inFlight() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.cur != nil
}

// startAsync reports whether the caller may start the background retry loop,
// and marks it running if so. The caller must call asyncDone when it ends.
func (g *renumberGate) startAsync() bool {
	return g.asyncActive.CompareAndSwap(false, true)
}

func (g *renumberGate) asyncDone() {
	g.asyncActive.Store(false)
}

// missingGuestIPv4 returns the IPv4 addresses that requested asks for and
// that no interface in guest carries.
func missingGuestIPv4(requested, guest []*pbTypes.Interface) []string {
	have := map[string]bool{}
	for _, gi := range guest {
		if gi == nil {
			continue
		}
		for _, addr := range gi.IPAddresses {
			if addr != nil {
				have[addr.Address] = true
			}
		}
	}
	var missing []string
	for _, ri := range requested {
		if ri == nil {
			continue
		}
		for _, addr := range ri.IPAddresses {
			if addr == nil || addr.Family != pbTypes.IPFamily_v4 || addr.Address == "" {
				continue
			}
			if !have[addr.Address] {
				missing = append(missing, addr.Address)
			}
		}
	}
	return missing
}
