package audit

import (
	"context"
	"fmt"
	"time"

	"go.laravel.com/db"
)

// Prune deletes at most batch expired events and their snapshots in a single
// transaction. Call from trusted maintenance code until it returns zero.
// Nothing runs automatically and zero retention preserves all data.
func (j *Journal) Prune(ctx context.Context, batch int) (int64, error) {
	if err := j.validate(); err != nil {
		return 0, err
	}
	if j.cfg.Retention == 0 {
		return 0, nil
	}
	if batch < 1 || batch > 500 {
		return 0, fmt.Errorf("%w: prune batch", ErrInvalid)
	}
	cutoff := time.Now().UTC().Add(-j.cfg.Retention).UnixMicro()
	return db.TransactionValue(ctx, func(tx context.Context) (int64, error) {
		// Different application clocks can expire a change marker before an
		// older event for the same subject. Dropping it could make a deleted
		// lifetime current again. Keep it until that earlier row also expires.
		earlier := db.Table(j.events+" as prior").
			WhereEq("candidate.is_change", true).
			WhereColumn("prior.subject_key", "=", "candidate.subject_key").
			WhereColumn("prior.id", "<", "candidate.id").
			WhereGe("prior.created_at", cutoff)
		rows, err := db.Table(j.events+" as candidate").Select("id").WhereLt("created_at", cutoff).
			WhereNotExists(earlier).OrderBy("id").Limit(batch).LockForUpdate().Get[struct{ ID int64 }](tx)
		if err != nil || len(rows) == 0 {
			return 0, err
		}
		ids := make([]int64, len(rows))
		for i, r := range rows {
			ids[i] = r.ID
		}
		if _, err := db.Table(j.versions).WhereIn("event_id", ids).Delete(tx); err != nil {
			return 0, err
		}
		return db.Table(j.events).WhereIn("id", ids).Delete(tx)
	})
}
