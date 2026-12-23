// Copyright (c) 2026 Kata Contributors
//
// SPDX-License-Identifier: Apache-2.0
//

package virtcontainers

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/kata-containers/kata-containers/src/runtime/virtcontainers/types"
)

// workloadFreeze records whether the sandbox's containers are held frozen
// across a save and the restore that follows it.
//
// A guest restored from a saved state runs before whoever drives the restore
// knows that it is reachable. If the restore is then given up, a second
// restore from the same saved state would start from memory that no longer
// matches what the first guest wrote to its volumes. Freezing the containers
// before the save, and thawing them only on request after the restore, keeps
// the workload from writing anything until the restore is confirmed, so the
// saved state stays good for another restore until then.
//
// The freeze uses the in-guest agent's container pause, which leaves the
// container state machine untouched: the containers stay "running" for
// every caller, they just do not get scheduled.
type workloadFreeze struct {
	mu sync.Mutex
	// frozen is true from a successful freeze, or from a restore of a
	// state saved frozen, until a thaw has been asked for.
	frozen bool
	// unthawed holds the containers a thaw could not resume, so that a
	// later thaw retries exactly those.
	unthawed map[string]struct{}
}

// ErrWorkloadNotFrozen is returned by ThawWorkload when there is nothing
// to thaw.
var ErrWorkloadNotFrozen = errors.New("workload is not frozen")

// ErrThawNotStarted is returned by ThawWorkload when the guest did not
// answer the check made before anything is resumed. Nothing was resumed and
// the sandbox still reports the workload frozen, so a caller that restored
// this guest from a saved state may still give it up and restore the same
// state again.
var ErrThawNotStarted = errors.New("thaw not started: the guest does not answer")

// thawCheckTimeout bounds the check a thaw makes of the guest before it
// resumes anything.
const thawCheckTimeout = 5 * time.Second

// ErrWorkloadPartlyFrozen is returned by FreezeWorkload when a freeze failed
// and could not be undone: some container may still be paused. A save taken
// now would restore with that container paused and nothing to say so, so the
// caller must not save. ThawWorkload retries the containers concerned.
var ErrWorkloadPartlyFrozen = errors.New("workload left partly frozen")

// workloadFreezeTimeout bounds the freeze, and separately the undo of a
// failed one. Freezing is a write to a cgroup file in the guest. A guest
// that cannot do it in this time is not going to, and the save must not
// wait for it. The undo cannot share that budget: after a timeout nothing
// of it is left, and a freeze given up without an undo would leave
// containers paused. A freeze that fails can therefore take up to twice
// this long; one that succeeds, at most this long.
const workloadFreezeTimeout = 10 * time.Second

// freezeTargets returns the containers to freeze: the workload containers
// that are running. The sandbox (pause) container shares the sandbox's id
// and runs nothing that writes; the guest refuses to pause it, and a
// container that is not running has nothing to stop. The caller holds no
// sandbox lock: the set of containers does not change during a save or the
// wiring of a restore.
func (s *Sandbox) freezeTargets() []*Container {
	out := make([]*Container, 0, len(s.containers))
	for _, c := range s.thawTargets() {
		if c.state.State == types.StateRunning {
			out = append(out, c)
		}
	}
	return out
}

// thawTargets returns the containers to thaw: every workload container,
// whatever state this runtime has on record for it. After a restore the
// record is rebuilt and need not say "running" for a container that was
// frozen while running, and a container left frozen never runs again. A
// container that turns out not to be paused is not an error, see
// notPaused.
func (s *Sandbox) thawTargets() []*Container {
	out := make([]*Container, 0, len(s.containers))
	for _, c := range s.containers {
		if c == nil || c.id == s.id {
			continue
		}
		out = append(out, c)
	}
	// In id order, so a freeze, its undo and their logs do not depend on
	// the order of a map.
	sort.Slice(out, func(i, j int) bool { return out[i].id < out[j].id })
	return out
}

// notPaused reports whether err is the guest agent saying the container it
// was asked to resume is not paused. For a thaw that is the wanted state.
func notPaused(err error) bool {
	return err != nil && strings.Contains(err.Error(), "not paused")
}

// FreezeWorkload pauses every workload container through the in-guest
// agent, within workloadFreezeTimeout. It is all or nothing: if one
// container cannot be paused, the ones already paused are resumed and the
// error is returned, leaving the workload running as before. When that undo
// does not complete either, the error is ErrWorkloadPartlyFrozen and the
// containers concerned are kept for ThawWorkload to retry.
func (s *Sandbox) FreezeWorkload(ctx context.Context) error {
	s.freeze.mu.Lock()
	defer s.freeze.mu.Unlock()
	if s.freeze.frozen {
		return nil
	}
	// The undo gets its own time: the freeze's may be what just ran out.
	undo := func() error {
		uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), workloadFreezeTimeout)
		defer cancel()
		return s.resumeUnthawed(uctx)
	}
	if len(s.freeze.unthawed) > 0 {
		// Left over from an earlier freeze that could not be undone.
		if err := undo(); err != nil {
			return fmt.Errorf("%w: %v", ErrWorkloadPartlyFrozen, err)
		}
	}
	fctx, cancel := context.WithTimeout(ctx, workloadFreezeTimeout)
	defer cancel()
	var done []*Container
	for _, c := range s.freezeTargets() {
		if err := s.agent.pauseContainer(fctx, s, *c); err != nil {
			// The container whose pause failed is undone with the rest: a
			// pause that timed out may still have taken effect.
			s.freeze.unthawed = map[string]struct{}{c.id: {}}
			for _, d := range done {
				s.freeze.unthawed[d.id] = struct{}{}
			}
			if uerr := undo(); uerr != nil {
				s.Logger().WithError(uerr).Error("FreezeWorkload: could not undo a failed freeze")
				return fmt.Errorf("pause container %s: %v: %w", c.id, err, ErrWorkloadPartlyFrozen)
			}
			return fmt.Errorf("pause container %s: %w", c.id, err)
		}
		done = append(done, c)
	}
	s.freeze.frozen = true
	s.Logger().WithField("containers", len(done)).Warn("FreezeWorkload: workload frozen")
	return nil
}

// MarkWorkloadFrozen records that this sandbox was restored from a state
// saved with its workload frozen.
func (s *Sandbox) MarkWorkloadFrozen() {
	s.freeze.mu.Lock()
	s.freeze.frozen = true
	s.freeze.mu.Unlock()
}

// WorkloadFrozen reports whether the workload is held frozen and no thaw
// has been asked for yet.
func (s *Sandbox) WorkloadFrozen() bool {
	s.freeze.mu.Lock()
	defer s.freeze.mu.Unlock()
	return s.freeze.frozen
}

// ThawWorkload resumes every container through the in-guest agent. It first
// checks that the guest answers: if it does not, nothing is resumed, the
// sandbox goes on reporting the workload frozen and the error is
// ErrThawNotStarted. Past that check the workload may run, so the sandbox
// stops reporting itself frozen even if a container fails to resume. The
// error then names the containers that did not; calling again retries only
// those.
func (s *Sandbox) ThawWorkload(ctx context.Context) error {
	s.freeze.mu.Lock()
	defer s.freeze.mu.Unlock()
	if !s.freeze.frozen && len(s.freeze.unthawed) == 0 {
		return ErrWorkloadNotFrozen
	}
	if s.freeze.frozen {
		cctx, cancel := context.WithTimeout(ctx, thawCheckTimeout)
		err := s.agent.check(cctx)
		cancel()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrThawNotStarted, err)
		}
		s.freeze.frozen = false
		s.freeze.unthawed = make(map[string]struct{})
		for _, c := range s.thawTargets() {
			s.freeze.unthawed[c.id] = struct{}{}
		}
	}
	if err := s.resumeUnthawed(ctx); err != nil {
		return err
	}
	s.Logger().Warn("ThawWorkload: workload thawed")
	return nil
}

// forgetContainer drops a container that is being removed from the set a
// thaw retries, so that a later container with the same id is never resumed
// or counted in its place.
func (s *Sandbox) forgetContainer(id string) {
	s.freeze.mu.Lock()
	delete(s.freeze.unthawed, id)
	s.freeze.mu.Unlock()
}

// resumeUnthawed resumes the containers in freeze.unthawed and drops each
// one that resumed, or was not paused, from the set. The caller holds
// freeze.mu.
func (s *Sandbox) resumeUnthawed(ctx context.Context) error {
	var failed []string
	var firstErr error
	for _, c := range s.thawTargets() {
		if _, ok := s.freeze.unthawed[c.id]; !ok {
			continue
		}
		if err := s.agent.resumeContainer(ctx, s, *c); err != nil && !notPaused(err) {
			failed = append(failed, c.id)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		delete(s.freeze.unthawed, c.id)
	}
	if firstErr != nil {
		return fmt.Errorf("resume containers %v: %w", failed, firstErr)
	}
	s.freeze.unthawed = nil
	return nil
}
