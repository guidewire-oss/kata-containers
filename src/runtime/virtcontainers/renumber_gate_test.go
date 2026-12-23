// Copyright (c) 2026
//
// SPDX-License-Identifier: Apache-2.0
//

package virtcontainers

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pbTypes "github.com/kata-containers/kata-containers/src/runtime/virtcontainers/pkg/agent/protocols"
	"github.com/stretchr/testify/assert"
)

// waitForRenumberWaiter returns once a caller is blocked on the renumber in
// flight, so a test releases that renumber only with a waiter in place.
func waitForRenumberWaiter(t *testing.T, g *renumberGate) {
	t.Helper()
	assert.Eventually(t, func() bool { return g.waiting.Load() == 1 },
		5*time.Second, time.Millisecond, "no caller started waiting on the renumber in flight")
}

func TestRenumberGateRunsOneAtATime(t *testing.T) {
	assert := assert.New(t)
	var g renumberGate
	var running, maxRunning, calls atomic.Int32

	fn := func(context.Context) error {
		calls.Add(1)
		n := running.Add(1)
		for {
			m := maxRunning.Load()
			if n <= m || maxRunning.CompareAndSwap(m, n) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		running.Add(-1)
		return nil
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := g.run(context.Background(), fn)
			assert.NoError(err)
		}()
	}
	wg.Wait()

	assert.Equal(int32(1), maxRunning.Load(), "two renumbers ran side by side")
	assert.GreaterOrEqual(calls.Load(), int32(1))
}

func TestRenumberGateWaiterJoinsASuccessfulRun(t *testing.T) {
	assert := assert.New(t)
	var g renumberGate
	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32

	go func() {
		_, _ = g.run(context.Background(), func(context.Context) error {
			calls.Add(1)
			close(started)
			<-release
			return nil
		})
	}()
	<-started

	res := make(chan bool, 1)
	go func() {
		joined, err := g.run(context.Background(), func(context.Context) error {
			calls.Add(1)
			return nil
		})
		assert.NoError(err)
		res <- joined
	}()
	waitForRenumberWaiter(t, &g)
	close(release)

	assert.True(<-res, "the waiting caller should have joined the first run")
	assert.Equal(int32(1), calls.Load(), "the request was sent twice")
}

func TestRenumberGateWaiterRunsAfterAFailedRun(t *testing.T) {
	assert := assert.New(t)
	var g renumberGate
	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32

	go func() {
		_, _ = g.run(context.Background(), func(context.Context) error {
			calls.Add(1)
			close(started)
			<-release
			return errors.New("agent did not answer")
		})
	}()
	<-started

	res := make(chan bool, 1)
	go func() {
		joined, err := g.run(context.Background(), func(context.Context) error {
			calls.Add(1)
			return nil
		})
		assert.NoError(err)
		res <- joined
	}()
	waitForRenumberWaiter(t, &g)
	close(release)

	assert.False(<-res, "a failed run must not satisfy the waiting caller")
	assert.Equal(int32(2), calls.Load())
}

func TestRenumberGateWaitEndsWithTheContext(t *testing.T) {
	assert := assert.New(t)
	var g renumberGate
	started := make(chan struct{})
	release := make(chan struct{})
	defer close(release)

	go func() {
		_, _ = g.run(context.Background(), func(context.Context) error {
			close(started)
			<-release
			return nil
		})
	}()
	<-started

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	called := false
	joined, err := g.run(ctx, func(context.Context) error { called = true; return nil })

	assert.ErrorIs(err, context.DeadlineExceeded)
	assert.False(joined)
	assert.False(called)
}

func TestRenumberGateInFlight(t *testing.T) {
	assert := assert.New(t)
	var g renumberGate
	assert.False(g.inFlight(), "nothing has run yet")

	started := make(chan struct{})
	release := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, err := g.run(context.Background(), func(context.Context) error {
			close(started)
			<-release
			return errors.New("the guest did not answer")
		})
		assert.Error(err)
	}()

	<-started
	assert.True(g.inFlight(), "a renumber is running")
	close(release)
	<-done
	assert.False(g.inFlight(), "a failed renumber is over too")
}

func TestRenumberGateAllowsOneBackgroundLoop(t *testing.T) {
	assert := assert.New(t)
	var g renumberGate

	assert.True(g.startAsync())
	assert.False(g.startAsync(), "a second background loop was allowed to start")
	g.asyncDone()
	assert.True(g.startAsync())
}

func TestRenumberGateCallerWithEndedContextNeverStarts(t *testing.T) {
	assert := assert.New(t)
	var g renumberGate
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	called := false
	joined, err := g.run(ctx, func(context.Context) error { called = true; return nil })

	assert.ErrorIs(err, context.Canceled)
	assert.False(joined)
	assert.False(called, "a caller whose context had ended started a renumber")
}

func TestRenumberGateLateCallerJoinsOrRunsNeverBoth(t *testing.T) {
	assert := assert.New(t)
	// Callers that arrive at any point of a run either join it or, with no
	// run in flight, start their own: fn calls plus joins equals callers.
	for round := 0; round < 200; round++ {
		var g renumberGate
		var calls, joins atomic.Int32
		var wg sync.WaitGroup
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				joined, err := g.run(context.Background(), func(context.Context) error {
					calls.Add(1)
					return nil
				})
				assert.NoError(err)
				if joined {
					joins.Add(1)
				}
			}()
		}
		wg.Wait()
		assert.Equal(int32(4), calls.Load()+joins.Load())
		assert.GreaterOrEqual(calls.Load(), int32(1))
	}
}

func TestMissingGuestIPv4(t *testing.T) {
	assert := assert.New(t)
	v4 := func(a string) *pbTypes.IPAddress {
		return &pbTypes.IPAddress{Family: pbTypes.IPFamily_v4, Address: a, Mask: "32"}
	}
	v6 := &pbTypes.IPAddress{Family: pbTypes.IPFamily_v6, Address: "fd00::2", Mask: "64"}
	requested := []*pbTypes.Interface{{Name: "eth0", IPAddresses: []*pbTypes.IPAddress{v4("10.0.4.7"), v6}}}

	assert.Empty(missingGuestIPv4(requested, []*pbTypes.Interface{
		{Name: "lo", IPAddresses: []*pbTypes.IPAddress{v4("127.0.0.1")}},
		{Name: "eth0", IPAddresses: []*pbTypes.IPAddress{v4("10.0.4.7")}},
	}), "the address is on the guest; IPv6 is not checked")

	assert.Equal([]string{"10.0.4.7"}, missingGuestIPv4(requested, []*pbTypes.Interface{
		{Name: "eth0", IPAddresses: []*pbTypes.IPAddress{v4("10.0.9.9")}},
	}), "the guest kept its old address")

	assert.Equal([]string{"10.0.4.7"}, missingGuestIPv4(requested, nil))
	assert.Empty(missingGuestIPv4(nil, nil))
}
