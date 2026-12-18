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

	"github.com/stretchr/testify/assert"
)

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
	// Give the second caller time to block on the gate before the first ends.
	time.Sleep(30 * time.Millisecond)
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
	time.Sleep(30 * time.Millisecond)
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

func TestRenumberGateAllowsOneBackgroundLoop(t *testing.T) {
	assert := assert.New(t)
	var g renumberGate

	assert.True(g.startAsync())
	assert.False(g.startAsync(), "a second background loop was allowed to start")
	g.asyncDone()
	assert.True(g.startAsync())
}
