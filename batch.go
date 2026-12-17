package audit

import (
	"context"

	"go.laravel.com/db"
)

// AppendMany inserts trusted events in order in the caller's transaction.
// Return any error to the transaction so all writes roll back together.
// Each version uses the actual ID of its header. Versions can be buffered
// until this call returns. Use Append when a callback needs to read previous
// snapshots while processing the next entry.
func (j *Journal) AppendMany(ctx context.Context, entries []Entry) error {
	if err := j.validate(); err != nil {
		return err
	}
	if !db.InTransaction(ctx) {
		return ErrTransaction
	}
	batch := versionBatch{table: j.versions, rows: make([]db.Values, 0, min(len(entries), maxVersions))}
	for i := range entries {
		if err := j.appendEntry(ctx, entries[i], &batch); err != nil {
			return err
		}
	}
	return batch.flush(db.Writer(ctx))
}

const (
	// Four bound parameters per version, at most 400 per statement.
	maxVersions     = 100
	maxVersionBytes = 1 << 20
)

// versionBatch is local to one AppendMany call. Only the encoded snapshots
// are buffered. Headers and lifetime checks run immediately in input order.
type versionBatch struct {
	table string
	rows  []db.Values
	size  int
}

func (b *versionBatch) add(ctx context.Context, row db.Values, size int) error {
	if size > maxVersionBytes-b.size {
		if err := b.flush(ctx); err != nil {
			return err
		}
	}
	b.rows = append(b.rows, row)
	b.size += size
	// A single larger snapshot keeps the same limits as Append.
	if len(b.rows) == maxVersions || b.size >= maxVersionBytes {
		return b.flush(ctx)
	}
	return nil
}

func (b *versionBatch) flush(ctx context.Context) error {
	if len(b.rows) == 0 {
		return nil
	}
	if err := db.Table(b.table).Insert(ctx, b.rows...); err != nil {
		return err
	}
	clear(b.rows)
	b.rows = b.rows[:0]
	b.size = 0
	return nil
}
