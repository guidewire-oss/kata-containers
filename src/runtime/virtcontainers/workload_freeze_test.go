// Copyright (c) 2026 Kata Contributors
//
// SPDX-License-Identifier: Apache-2.0
//

package virtcontainers

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/kata-containers/kata-containers/src/runtime/virtcontainers/types"
)

// freezeAgent records container pauses and resumes and fails the ones
// it is told to.
type freezeAgent struct {
	mockAgent
	paused     map[string]bool
	failPause  map[string]bool
	failResume map[string]bool
	hangPause  map[string]bool
	failCheck  bool
	checks     int
	pauses     []string
	resumes    []string
	// pauseDeadlines holds how far away the deadline of each pause's
	// context was; -1 when the context had none.
	pauseDeadlines []time.Duration
}

func (a *freezeAgent) pauseContainer(ctx context.Context, _ *Sandbox, c Container) error {
	a.pauses = append(a.pauses, c.id)
	if d, ok := ctx.Deadline(); ok {
		a.pauseDeadlines = append(a.pauseDeadlines, time.Until(d))
	} else {
		a.pauseDeadlines = append(a.pauseDeadlines, -1)
	}
	if a.hangPause[c.id] {
		<-ctx.Done()
		return ctx.Err()
	}
	if a.failPause[c.id] {
		return errors.New("pause refused")
	}
	a.paused[c.id] = true
	return nil
}

func (a *freezeAgent) check(ctx context.Context) error {
	a.checks++
	if a.failCheck {
		return errors.New("the guest does not answer")
	}
	return nil
}

func (a *freezeAgent) resumeContainer(_ context.Context, _ *Sandbox, c Container) error {
	a.resumes = append(a.resumes, c.id)
	if a.failResume[c.id] {
		return errors.New("resume refused")
	}
	if !a.paused[c.id] {
		return errors.New("container status is: Running, not paused")
	}
	a.paused[c.id] = false
	return nil
}

func freezeTestSandbox(ids ...string) (*Sandbox, *freezeAgent) {
	a := &freezeAgent{paused: map[string]bool{}, failPause: map[string]bool{}, failResume: map[string]bool{}, hangPause: map[string]bool{}}
	s := &Sandbox{
		ctx:        context.Background(),
		id:         "sb",
		agent:      a,
		containers: map[string]*Container{},
	}
	for _, id := range ids {
		s.containers[id] = &Container{id: id, sandbox: s, state: types.ContainerState{State: types.StateRunning}}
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

func TestThawWorkloadDoesNotStartOnAGuestThatDoesNotAnswer(t *testing.T) {
	s, a := freezeTestSandbox("a", "b")
	a.paused["a"], a.paused["b"] = true, true
	s.MarkWorkloadFrozen()
	a.failCheck = true

	err := s.ThawWorkload(context.Background())
	assert.ErrorIs(t, err, ErrThawNotStarted)
	assert.True(t, s.WorkloadFrozen(), "nothing was resumed, so the workload is still frozen")
	assert.Empty(t, a.resumes, "no resume is sent to a guest that does not answer")

	a.failCheck = false
	assert.NoError(t, s.ThawWorkload(context.Background()))
	assert.False(t, s.WorkloadFrozen())
	assert.False(t, a.paused["a"])
	assert.False(t, a.paused["b"])
}

func TestThawWorkloadRetryOfAStartedThawIsNotReportedAsNotStarted(t *testing.T) {
	s, a := freezeTestSandbox("a")
	assert.NoError(t, s.FreezeWorkload(context.Background()))
	a.failResume["a"] = true
	assert.Error(t, s.ThawWorkload(context.Background()))

	a.failCheck = true
	a.checks = 0
	err := s.ThawWorkload(context.Background())
	assert.Error(t, err)
	assert.NotErrorIs(t, err, ErrThawNotStarted, "a thaw that began may have let the workload run")
	assert.Zero(t, a.checks, "the check belongs to the first thaw only")
}

func TestMarkWorkloadFrozenThenThaw(t *testing.T) {
	s, a := freezeTestSandbox("a")
	a.paused["a"] = true
	s.MarkWorkloadFrozen()
	assert.True(t, s.WorkloadFrozen())
	assert.NoError(t, s.ThawWorkload(context.Background()))
	assert.False(t, a.paused["a"])
}

func TestFreezeWorkloadSkipsTheSandboxContainerAndStoppedOnes(t *testing.T) {
	// "sb" is the sandbox (pause) container: it shares the sandbox's id.
	s, a := freezeTestSandbox("sb", "a", "stopped")
	s.containers["stopped"].state.State = types.StateStopped

	assert.NoError(t, s.FreezeWorkload(context.Background()))
	assert.Equal(t, []string{"a"}, a.pauses, "only the running workload container is paused")
	assert.True(t, s.WorkloadFrozen())
}

func TestFreezeWorkloadGivesUpOnAGuestThatDoesNotAnswer(t *testing.T) {
	s, a := freezeTestSandbox("a", "b")
	a.hangPause["a"], a.hangPause["b"] = true, true
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	start := time.Now()
	assert.Error(t, s.FreezeWorkload(ctx))
	assert.Less(t, time.Since(start), 5*time.Second, "the freeze must not outlast its deadline")
	assert.False(t, s.WorkloadFrozen(), "a freeze that did not finish leaves the workload unfrozen")
}

func TestThawWorkloadCoversARestoredContainerThatIsNotRunningOnRecord(t *testing.T) {
	// After a restore the runtime's record for a container frozen while
	// running need not say "running"; it must still be thawed.
	s, a := freezeTestSandbox("sb", "a")
	s.containers["a"].state.State = types.StateReady
	a.paused["a"] = true
	s.MarkWorkloadFrozen()

	assert.NoError(t, s.ThawWorkload(context.Background()))
	assert.Equal(t, []string{"a"}, a.resumes, "the sandbox container is not resumed, the workload is")
	assert.False(t, a.paused["a"])
}

func TestThawWorkloadAcceptsAContainerThatIsNotPaused(t *testing.T) {
	s, a := freezeTestSandbox("a", "b")
	a.paused["a"] = true // b was never paused
	s.MarkWorkloadFrozen()

	assert.NoError(t, s.ThawWorkload(context.Background()), "not paused is the wanted state, not a failure")
	assert.False(t, s.WorkloadFrozen())
}

func TestEnterContainerIsRefusedWhileTheWorkloadIsFrozen(t *testing.T) {
	s, _ := freezeTestSandbox("a")
	assert.NoError(t, s.FreezeWorkload(context.Background()))

	_, _, err := s.EnterContainer(context.Background(), "a", types.Cmd{})
	assert.ErrorContains(t, err, "held frozen")
}

func TestFreezeWorkloadHasItsOwnDeadline(t *testing.T) {
	// The caller's context has no deadline: the bound seen by the agent
	// is the freeze's own.
	s, a := freezeTestSandbox("a")
	assert.NoError(t, s.FreezeWorkload(context.Background()))
	if assert.Len(t, a.pauseDeadlines, 1) {
		assert.Greater(t, a.pauseDeadlines[0], workloadFreezeTimeout-5*time.Second)
		assert.LessOrEqual(t, a.pauseDeadlines[0], workloadFreezeTimeout)
	}
}

func TestFreezeWorkloadThatCannotBeUndoneSaysSo(t *testing.T) {
	s, a := freezeTestSandbox("a", "b", "c")
	a.failPause["b"] = true
	a.failResume["a"] = true

	err := s.FreezeWorkload(context.Background())
	assert.ErrorIs(t, err, ErrWorkloadPartlyFrozen)
	assert.False(t, s.WorkloadFrozen(), "a partly frozen workload is not reported frozen")
	assert.True(t, a.paused["a"], "a could not be resumed")

	// A thaw retries exactly what was left paused.
	a.failResume["a"] = false
	a.resumes = nil
	assert.NoError(t, s.ThawWorkload(context.Background()))
	assert.Equal(t, []string{"a"}, a.resumes)
	assert.False(t, a.paused["a"])
	assert.ErrorIs(t, s.ThawWorkload(context.Background()), ErrWorkloadNotFrozen)
}

func TestFreezeWorkloadUndoesTheContainerWhosePauseFailed(t *testing.T) {
	// A pause that timed out may still have taken effect in the guest.
	s, a := freezeTestSandbox("a")
	a.hangPause["a"] = true
	a.paused["a"] = true
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	err := s.FreezeWorkload(ctx)
	assert.Error(t, err)
	assert.NotErrorIs(t, err, ErrWorkloadPartlyFrozen)
	assert.Equal(t, []string{"a"}, a.resumes, "the undo runs after the freeze's context is done")
	assert.False(t, a.paused["a"])
}

func TestFreezeWorkloadFirstClearsWhatAnEarlierOneLeftPaused(t *testing.T) {
	s, a := freezeTestSandbox("a", "b")
	a.failPause["b"] = true
	a.failResume["a"] = true
	assert.ErrorIs(t, s.FreezeWorkload(context.Background()), ErrWorkloadPartlyFrozen)

	// Still stuck: the next freeze refuses again and pauses nothing.
	a.pauses = nil
	assert.ErrorIs(t, s.FreezeWorkload(context.Background()), ErrWorkloadPartlyFrozen)
	assert.Empty(t, a.pauses)

	// Once the guest answers, a freeze goes through.
	a.failResume["a"], a.failPause["b"] = false, false
	assert.NoError(t, s.FreezeWorkload(context.Background()))
	assert.True(t, s.WorkloadFrozen())
	assert.True(t, a.paused["a"] && a.paused["b"])
}

func TestRemovedContainerIsNotRetriedByALaterThaw(t *testing.T) {
	s, a := freezeTestSandbox("a", "b", "c")
	a.failPause["b"] = true
	a.failResume["a"] = true
	assert.ErrorIs(t, s.FreezeWorkload(context.Background()), ErrWorkloadPartlyFrozen)

	// "a" is removed while it is still on the retry list. A container that
	// later takes the same id is a different workload and must be left alone.
	old := s.containers["a"]
	assert.NoError(t, s.removeContainer("a"))
	s.containers["a"] = old
	a.failResume["a"] = false
	a.resumes = nil

	assert.ErrorIs(t, s.ThawWorkload(context.Background()), ErrWorkloadNotFrozen)
	assert.Empty(t, a.resumes)
}
