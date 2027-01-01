package dataplane

import (
	"context"
	"errors"
	"os/exec"
	"testing"
	"testing/synctest"
	"time"

	"zteplus/internal/model"
)

type stalledIPTables struct {
	calls, stallAt int
	err            error
}

func (r *stalledIPTables) Run(ctx context.Context, _ string, _ ...string) ([]byte, []byte, error) {
	r.calls++
	if r.calls == r.stallAt {
		if r.err != nil {
			return nil, nil, r.err
		}
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-time.After(time.Minute):
			return nil, nil, errors.New("stalled probe")
		}
	}
	return nil, nil, nil
}

func TestStalledFirewallProbe(t *testing.T) {
	for _, probe := range []string{"verify", "snapshot", "reconcile", "ensure", "ensure-body", "access", "teardown"} {
		t.Run(probe, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := &stalledIPTables{stallAt: 1}
				m := New(r, fakeSysctl{newFakeKernel()}, DefaultOptions())
				start := time.Now()
				switch probe {
				case "verify":
					if err := m.VerifyEngine(context.Background()); !errors.Is(err, context.DeadlineExceeded) || !m.EngineFailed() {
						t.Fatalf("verification must fail closed on timeout: %v", err)
					}
				case "snapshot":
					if m.Snapshot().SecGuard {
						t.Fatal("cannot confirm guard presence after a timeout")
					}
				case "reconcile":
					if err := m.Reconcile(context.Background()); !errors.Is(err, context.DeadlineExceeded) {
						t.Fatalf("reconcile error = %v, want deadline exceeded", err)
					}
				case "ensure", "ensure-body":
					if probe == "ensure-body" {
						r.stallAt = 2
					}
					if err := m.EnsureSecGuard(context.Background()); !errors.Is(err, context.DeadlineExceeded) {
						t.Fatalf("ensure error = %v after %v and %d commands, want deadline exceeded", err, time.Since(start), r.calls)
					}
				case "access":
					if err := m.SyncAccess(t.Context(), nil); !errors.Is(err, context.DeadlineExceeded) {
						t.Fatalf("sync access = %v, want deadline exceeded", err)
					}
				case "teardown":
					if err := m.teardownCaptureLocked(t.Context()); !errors.Is(err, context.DeadlineExceeded) {
						t.Fatalf("teardown = %v, want deadline exceeded", err)
					}
				}
				if elapsed := time.Since(start); elapsed > 5*time.Second || r.calls != r.stallAt {
					t.Fatalf("stalled probe took %v and ran %d commands; must not attempt repairs", elapsed, r.calls)
				}
			})
		})
	}
}

func TestGuardReadErrorDoesNotTriggerRewrite(t *testing.T) {
	for _, cause := range []error{exec.ErrWaitDelay, errors.New("temporary read failure")} {
		r := &stalledIPTables{stallAt: 2, err: cause}
		m := New(r, fakeSysctl{newFakeKernel()}, DefaultOptions())
		if err := m.EnsureSecGuard(t.Context()); !errors.Is(err, cause) || r.calls != 2 {
			t.Fatalf("guard read failed after the initial lookup: %v, %d commands", err, r.calls)
		}
	}
}

func TestGuardIPv6TimeoutDoesNotCreateChain(t *testing.T) {
	r := &stalledIPTables{stallAt: 1, err: exec.ErrWaitDelay}
	m := New(r, fakeSysctl{newFakeKernel()}, DefaultOptions())
	m.backend = ipv6Available{m.backend}
	m.ensureSecGuard6(t.Context())
	if r.calls != 1 {
		t.Fatalf("expected only the failed IPv6 listing, got %d commands", r.calls)
	}
}

type ipv6Available struct{ Backend }

func (ipv6Available) HasIPv6(context.Context) bool { return true }

func TestHasIPv6BoundedTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &stalledIPTables{stallAt: 1}
		b := newIPTablesBackend(r)
		start := time.Now()
		if b.HasIPv6(context.Background()) {
			t.Fatal("stalled ip6tables --version must return false")
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second || r.calls != 1 {
			t.Fatalf("HasIPv6 took %v with %d calls; expected bounded probe timeout", elapsed, r.calls)
		}
	})
}

func TestCheckAndReconcileShortCircuitOnProbeTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// Allow SEC_GUARD (INPUT + chain) checks to succeed, then stall on the
		// very first capture-jump listing inside standalone DNS mode.
		r := &stalledIPTables{stallAt: 3, err: context.DeadlineExceeded}
		m := New(r, fakeSysctl{newFakeKernel()}, DefaultOptions())
		m.mu.Lock()
		m.mode = model.ModeBypass
		m.policy.StandaloneDNS = true
		m.mu.Unlock()

		// Check must surface the probe deadline rather than falsely reporting
		// missing ZTEPLUS_DNS / ZTEPLUS_FWD_GUARD chains.
		res := m.Check(context.Background())
		if res.OK {
			t.Fatal("expected Check to report not OK on probe timeout")
		}
		for _, iss := range res.Issues {
			if iss == "empty or missing "+ChainDNSRedir || iss == "missing or drifted "+ChainFwdGuard {
				t.Fatalf("Check misclassified probe timeout as missing chain: %v", res.Issues)
			}
		}

		// Reconcile must also abort on probe timeout without running applyLocked.
		r2 := &stalledIPTables{stallAt: 1, err: context.DeadlineExceeded}
		m2 := New(r2, fakeSysctl{newFakeKernel()}, DefaultOptions())
		m2.mu.Lock()
		m2.mode = model.ModeBypass
		m2.policy.StandaloneDNS = true
		m2.mu.Unlock()
		if err := m2.Reconcile(context.Background()); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Reconcile err = %v, want deadline exceeded", err)
		}
		if r2.calls != 1 {
			t.Fatalf("Reconcile executed %d commands after probe timeout; must not rebuild", r2.calls)
		}
	})

	t.Run("resource_temporarily_unavailable_is_interrupted_not_missing", func(t *testing.T) {
		lockErr := errors.New("iptables: Another app is running: Resource temporarily unavailable")
		if !probeInterrupted(lockErr) {
			t.Fatal("probeInterrupted must treat Resource temporarily unavailable as transient lock contention")
		}
		r := &stalledIPTables{stallAt: 1, err: errors.New("iptables -t nat -S PREROUTING: exit status 4: Resource temporarily unavailable")}
		m := New(r, fakeSysctl{newFakeKernel()}, DefaultOptions())
		m.mu.Lock()
		m.mode = model.ModeBypass
		m.policy.StandaloneDNS = true
		m.mu.Unlock()
		if err := m.Reconcile(context.Background()); err == nil {
			t.Fatal("expected lock contention error from Reconcile")
		}
		if r.calls != 1 {
			t.Fatalf("Reconcile executed %d commands on lock contention; must not rebuild", r.calls)
		}
		if m.Snapshot().Aborted {
			t.Fatal("transient lock contention must not latch aborted=true")
		}
	})
}
