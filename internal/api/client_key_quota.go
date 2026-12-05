package api

import (
	"context"
	"time"

	"github.com/oh-my-cpa/oh-my-cpa/internal/cpa/management"
	"github.com/oh-my-cpa/oh-my-cpa/internal/quota"
	"github.com/oh-my-cpa/oh-my-cpa/internal/repository"
)

const sharedQuotaRefreshInterval = 5 * time.Minute

// sharedClientKeyBorrowing is what the gateway's routing policy asks OMC to observe.
type sharedClientKeyBorrowing struct {
	// Indexes are the connections some key may borrow.
	Indexes map[string]bool
	// Owners maps a connection to the usage identities of the keys that hold it as a primary.
	Owners map[string][]string
}

func (h *Handler) sharedClientKeyConnections(ctx context.Context, client *management.Client) (sharedClientKeyBorrowing, error) {
	if h.cfg.IsDemoMode {
		return sharedClientKeyBorrowing{}, nil
	}
	supported, err := client.SupportsClientKeyRouting(ctx)
	if err != nil || !supported {
		return sharedClientKeyBorrowing{}, err
	}
	raw, err := client.ConfigYAML(ctx)
	if err != nil {
		return sharedClientKeyBorrowing{}, err
	}
	routing, keys, err := management.ParseClientKeyRouting(raw)
	if err != nil {
		return sharedClientKeyBorrowing{}, err
	}
	owners, err := routing.Owners(keys, h.repo.UsageClientKeyFingerprint)
	if err != nil {
		return sharedClientKeyBorrowing{}, err
	}
	return sharedClientKeyBorrowing{Indexes: routing.SharedIndexes(keys), Owners: owners}, nil
}

// borrowedConnectionsByUsageKey maps each key's usage identity to the connections it
// borrows. It is best effort: a gateway that cannot be read yields nil, and the keys
// page then shows its totals without the owned/borrowed split.
func (h *Handler) borrowedConnectionsByUsageKey(ctx context.Context) map[string]map[string]bool {
	if h.cfg.IsDemoMode {
		return nil
	}
	instance, err := h.repo.GetInstance(ctx, defaultInstanceID())
	if err != nil {
		return nil
	}
	client, err := h.clientForInstance(ctx, instance)
	if err != nil {
		return nil
	}
	if supported, err := client.SupportsClientKeyRouting(ctx); err != nil || !supported {
		return nil
	}
	raw, err := client.ConfigYAML(ctx)
	if err != nil {
		return nil
	}
	routing, keys, err := management.ParseClientKeyRouting(raw)
	if err != nil {
		return nil
	}
	borrowed := make(map[string]map[string]bool)
	for _, key := range keys {
		shared := routing.Keys[routing.Fingerprint(key)].Shared
		if len(shared) == 0 {
			continue
		}
		identity, err := h.repo.UsageClientKeyFingerprint(key)
		if err != nil {
			continue
		}
		borrowed[identity] = make(map[string]bool, len(shared))
		for _, connection := range shared {
			borrowed[identity][connection.AuthIndex] = true
		}
	}
	return borrowed
}

// applyBorrowedUsage marks how much of each borrowing key's traffic a shared
// connection served. A key that borrows nothing carries no split.
func applyBorrowedUsage(dtos []ClientKeyUsageDTO, connections []repository.ClientKeyConnectionUsage, borrowed map[string]map[string]bool) {
	type total struct{ requests, tokens int64 }
	totals := make(map[string]total)
	for _, usage := range connections {
		if borrowed[usage.KeyFingerprint][usage.AuthIndex] {
			entry := totals[usage.KeyFingerprint]
			entry.requests += usage.Requests
			entry.tokens += usage.TotalTokens
			totals[usage.KeyFingerprint] = entry
		}
	}
	for index := range dtos {
		if _, borrows := borrowed[dtos[index].KeyFingerprint]; !borrows {
			continue
		}
		entry := totals[dtos[index].KeyFingerprint]
		dtos[index].BorrowedRequests, dtos[index].BorrowedTokens = &entry.requests, &entry.tokens
	}
}

func isSharedQuotaRefreshDue(candidate quota.AutoRefreshCandidate, nowMS int64) bool {
	lastAttemptAge := nowMS - candidate.LastAttemptAtMS
	if lastAttemptAge < time.Minute.Milliseconds() {
		return false
	}
	if nowMS-candidate.LastObservedAtMS >= sharedQuotaRefreshInterval.Milliseconds() {
		return true
	}
	for _, reset := range candidate.ResetAtMS {
		if reset > candidate.LastObservedAtMS && reset <= nowMS {
			return true
		}
	}
	return false
}

func (h *Handler) publishClientKeyQuota(ctx context.Context, client *management.Client, shared map[string]bool, owners map[string][]string) error {
	indexes := make([]string, 0, len(shared))
	for index := range shared {
		indexes = append(indexes, index)
	}
	snapshots, err := h.repo.GetLatestQuotaSnapshots(ctx, indexes)
	if err != nil {
		return err
	}
	readings := make(map[string]management.ClientKeyQuotaReading)
	for index, snapshot := range snapshots {
		reading, ok := clientKeyQuotaReading(index, snapshot)
		if !ok {
			continue
		}
		if err := h.attributeOthersUsage(ctx, index, &reading, owners[index]); err != nil {
			return err
		}
		readings[index] = reading
	}
	return client.ReplaceClientKeyQuota(ctx, readings)
}

const (
	claudeFiveHourWindow = 5 * time.Hour
	claudeWeeklyWindow   = 7 * 24 * time.Hour
)

// attributeOthersUsage sets the share of each window consumed by traffic that is not
// the owners' own, in proportion to the owners' share of the window's request cost.
// It assumes the connection is used through the gateway; use outside it raises the
// connection's used percentage and is attributed the same way.
func (h *Handler) attributeOthersUsage(ctx context.Context, index string, reading *management.ClientKeyQuotaReading, owners []string) error {
	windows := []struct {
		resetAtMS int64
		period    time.Duration
		remaining float64
		used      *float64
	}{
		{reading.FiveHourResetAt, claudeFiveHourWindow, reading.FiveHourRemaining, &reading.OthersFiveHourUsed},
		{reading.WeeklyResetAt, claudeWeeklyWindow, reading.WeeklyRemaining, &reading.OthersWeeklyUsed},
	}
	for _, window := range windows {
		if window.resetAtMS == 0 {
			continue
		}
		share, err := h.repo.ClientKeyOthersShare(ctx, defaultInstanceID(), index, owners, window.resetAtMS-window.period.Milliseconds())
		if err != nil {
			return err
		}
		*window.used = (100 - window.remaining) * share
	}
	return nil
}

func clientKeyQuotaReading(index string, snapshot repository.QuotaSnapshotRecord) (management.ClientKeyQuotaReading, bool) {
	reading := management.ClientKeyQuotaReading{ObservedAt: snapshot.ObservedAtMS}
	if snapshot.Provider != "claude" {
		return reading, false
	}
	var hasFiveHour, hasWeekly bool
	for _, window := range normalizedQuotaFromSnapshot(index, snapshot).Windows {
		if window.Scope != "standard" || window.IsDisplayOnly || window.RemainingPercent == nil {
			continue
		}
		remaining := *window.RemainingPercent
		var reset int64
		if window.ResetAtMS != nil {
			reset = *window.ResetAtMS
		} else if remaining != 100 {
			// Claude can report full quota before a window has started.
			continue
		}
		switch window.ID {
		case "five_hour":
			reading.FiveHourRemaining, reading.FiveHourResetAt = remaining, reset
			hasFiveHour = true
		case "seven_day":
			reading.WeeklyRemaining, reading.WeeklyResetAt = remaining, reset
			hasWeekly = true
		}
	}
	return reading, hasFiveHour && hasWeekly
}
