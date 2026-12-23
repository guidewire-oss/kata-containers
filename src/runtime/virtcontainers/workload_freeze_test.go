// Copyright (c) 2026 Kata Contributors
//
// SPDX-License-Identifier: Apache-2.0
//

package virtcontainers

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
)

// freezeAgent records container pauses and resumes and fails the ones
// it is told to.
type freezeAgent struct {
	mockAgent
	paused     map[string]bool
	failPause  map[string]bool
	failResume map[string]bool
	resumes    []string
}

func (a *freezeAgent) pauseContainer(_ context.Context, _ *Sandbox, c Container) error {
	if a.failPause[c.id] {
		return errors.New("pause refused")
	}
	a.paused[c.id] = true
	return nil
}

func (a *freezeAgent) resumeContainer(_ context.Context, _ *Sandbox, c Container) error {
	a.resumes = append(a.resumes, c.id)
	if a.failResume[c.id] {
		return errors.New("resume refused")
	}
	a.paused[c.id] = false
	return nil
}

func freezeTestSandbox(ids ...string) (*Sandbox, *freezeAgent) {
	a := &freezeAgent{paused: map[string]bool{}, failPause: map[string]bool{}, failResume: map[string]bool{}}
	s := &Sandbox{
		ctx:        context.Background(),
		id:         "sb",
		agent:      a,
		containers: map[string]*Container{},
	}
	for _, id := range ids {
		s.containers[id] = &Container{id: id, sandbox: s}
	}
	return s, a
}

func TestFreezeWorkloadPausesEveryContainer(t *testing.T) {
	s, a := freezeTestSandbox("a", "b")
	assert.False(t, s.WorkloadFrozen())
	assert.NoError(t, s.FreezeWorkload(context.Background()))
	assert.True(t, s.WorkloadFrozen())
	assert.True(t, a.paused["a"] && a.paused["b"])

	assert.NoError(t, s.ThawWorkload(context.Background()))
	assert.False(t, s.WorkloadFrozen())
	assert.False(t, a.paused["a"] || a.paused["b"])
	assert.ErrorIs(t, s.ThawWorkload(context.Background()), ErrWorkloadNotFrozen,
		"a second thaw has nothing to do")
}

func TestFreezeWorkloadIsAllOrNothing(t *testing.T) {
	s, a := freezeTestSandbox("a", "b", "c")
	a.failPause["b"] = true
	a.failPause["c"] = true
	assert.Error(t, s.FreezeWorkload(context.Background()))
	assert.False(t, s.WorkloadFrozen(), "a failed freeze leaves the workload running")
	for id, p := range a.paused {
		assert.False(t, p, "container %s must not stay paused after a failed freeze", id)
	}
}

func TestThawWorkloadRetriesOnlyWhatFailed(t *testing.T) {
	s, a := freezeTestSandbox("a", "b")
	assert.NoError(t, s.FreezeWorkload(context.Background()))
	a.failResume["b"] = true

	assert.Error(t, s.ThawWorkload(context.Background()))
	assert.False(t, s.WorkloadFrozen(), "once a thaw is asked for the workload may run")
	assert.False(t, a.paused["a"])
	assert.True(t, a.paused["b"])

	a.failResume["b"] = false
	a.resumes = nil
	assert.NoError(t, s.ThawWorkload(context.Background()))
	assert.Equal(t, []string{"b"}, a.resumes, "the retry resumes only the container that failed")
	assert.False(t, a.paused["b"])
}

func TestMarkWorkloadFrozenThenThaw(t *testing.T) {
	s, a := freezeTestSandbox("a")
	a.paused["a"] = true
	s.MarkWorkloadFrozen()
	assert.True(t, s.WorkloadFrozen())
	assert.NoError(t, s.ThawWorkload(context.Background()))
	assert.False(t, a.paused["a"])
}
