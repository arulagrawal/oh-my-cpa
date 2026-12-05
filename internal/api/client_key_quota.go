package api

import (
	"context"
	"time"

	"github.com/oh-my-cpa/oh-my-cpa/internal/cpa/management"
	"github.com/oh-my-cpa/oh-my-cpa/internal/quota"
	"github.com/oh-my-cpa/oh-my-cpa/internal/repository"
)

const sharedQuotaRefreshInterval = 5 * time.Minute

func (h *Handler) sharedClientKeyConnections(ctx context.Context, client *management.Client) (map[string]bool, error) {
	if h.cfg.IsDemoMode {
		return nil, nil
	}
	supported, err := client.SupportsClientKeyRouting(ctx)
	if err != nil || !supported {
		return nil, err
	}
	raw, err := client.ConfigYAML(ctx)
	if err != nil {
		return nil, err
	}
	routing, keys, err := management.ParseClientKeyRouting(raw)
	if err != nil {
		return nil, err
	}
	return routing.SharedIndexes(keys), nil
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

func (h *Handler) publishClientKeyQuota(ctx context.Context, client *management.Client, shared map[string]bool) error {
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
		if reading, ok := clientKeyQuotaReading(index, snapshot); ok {
			readings[index] = reading
		}
	}
	return client.ReplaceClientKeyQuota(ctx, readings)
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
