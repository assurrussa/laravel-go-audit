package audit_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"go.laravel.com/db"

	audit "github.com/assurrussa/laravel-go-audit"
)

// A delete followed by creation can commit while the application is deciding
// whether the caller may read this ID. A grant for the new row cannot release
// a page of the old row's snapshots.
func TestLifetimeChangesDuringRead(t *testing.T) {
	ctx, j, c := local(t)
	tracker := audit.Track[order]("orders").Fields("price")
	old := order{ID: 7, Price: 100}
	check(t, db.Transaction(ctx, func(tx context.Context) error { return tracker.Create(tx, j, old) }))
	switched := false
	c.Authorize = func(ctx context.Context, _ audit.Entry) error {
		if switched {
			return nil
		}
		switched = true
		return db.Transaction(ctx, func(tx context.Context) error {
			if err := tracker.Delete(tx, j, old); err != nil {
				return err
			}
			return tracker.Create(tx, j, order{ID: 7, Price: 200})
		})
	}
	page, err := audit.New(c).History(ctx, audit.Subject("orders", "7"))
	check(t, err)
	if !switched || len(page.Entries) != 0 || page.Next != 0 {
		t.Fatalf("old history returned after reuse: %+v", page)
	}
	page, err = j.History(ctx, audit.Subject("orders", "7"))
	check(t, err)
	if len(page.Entries) != 1 || page.Entries[0].Kind != audit.Created {
		t.Fatalf("replacement history: %+v", page)
	}
}

func checkPruneHonorsSubjectOrder(t *testing.T, ctx context.Context, j *audit.Journal, c audit.Config) {
	t.Helper()
	tracker := audit.Track[order]("orders").Fields("price")
	row := order{ID: 7, Price: 100}
	check(t, db.Transaction(ctx, func(tx context.Context) error {
		if err := tracker.Create(tx, j, row); err != nil {
			return err
		}
		if err := tracker.Delete(tx, j, row); err != nil {
			return err
		}
		return tracker.Create(tx, j, order{ID: 9})
	}))
	// Application clocks may differ. The delete expires before the creation.
	_, err := db.Table(c.Prefix+"events").WhereGt("id", 1).Update(ctx, db.Values{"created_at": int64(1)})
	check(t, err)
	c.Retention = 24 * time.Hour
	p := audit.New(c)
	n, err := p.Prune(ctx, 1)
	check(t, err)
	if n != 1 {
		t.Fatalf("other subject was blocked: %d", n)
	}
	page, err := j.History(ctx, audit.Subject("orders", "7"))
	check(t, err)
	if len(page.Entries) != 0 {
		t.Fatal("prune resurrected a deleted record")
	}
	n, err = p.Prune(ctx, 1)
	check(t, err)
	if n != 0 {
		t.Fatal("pruned a required lifecycle marker")
	}
	_, err = db.Table(c.Prefix+"events").WhereEq("id", 1).Update(ctx, db.Values{"created_at": int64(1)})
	check(t, err)
	n, err = p.Prune(ctx, 2)
	check(t, err)
	if n != 2 {
		t.Fatalf("expired lifetime left behind: %d", n)
	}
}

func TestPrunedActivityIsNotCurrent(t *testing.T) {
	ctx, j, c := local(t)
	check(t, j.Log(ctx, audit.Event(audit.Viewed).Subject("orders", "7")))
	page, err := j.History(ctx, audit.Subject("orders", "7"))
	check(t, err)
	_, err = db.Table(c.Prefix+"events").WhereEq("id", 1).Update(ctx, db.Values{"created_at": int64(1)})
	check(t, err)
	c.Retention = time.Hour
	_, err = audit.New(c).Prune(ctx, 5)
	check(t, err)
	active, err := j.IsCurrent(ctx, page.Entries[0])
	check(t, err)
	if active {
		t.Fatal("an empty journal cannot prove the current lifetime")
	}
}

func TestTrackerIgnoresTransientFields(t *testing.T) {
	type item struct {
		ID        int64
		Label     string
		Temporary string  `db:"-"`
		Related   []order `model:"hasMany"`
	}
	ctx, j, _ := local(t)
	before := item{ID: 1, Label: "A"}
	after := before
	after.Temporary = "request-dependent"
	after.Related = []order{{ID: 10}}
	tracker := audit.Track[item]("items").Fields("label")
	check(t, db.Transaction(ctx, func(tx context.Context) error { return tracker.Record(tx, j, before, after) }))
	p, err := j.List(ctx, audit.Filter{})
	check(t, err)
	if len(p.Entries) != 0 {
		t.Fatal("non-persisted fields caused an update event")
	}
}

func TestMaskBoundaries(t *testing.T) {
	ctx, j, _ := local(t)
	for _, key := range []string{"id", "revision"} {
		t.Run(key, func(t *testing.T) {
			tr := audit.Track[order]("orders").Fields(key).Mask(key)
			err := db.Transaction(ctx, func(tx context.Context) error { return tr.Create(tx, j, order{ID: 7, Revision: 4}) })
			if !errors.Is(err, audit.ErrInvalid) {
				t.Fatalf("masked column exposed via event header: %v", err)
			}
		})
	}
	// JSON replaces invalid UTF-8 with U+FFFD. Reject keys that could turn
	// into another field name, including keys inside a repeater.
	for _, fields := range []map[string]any{
		{"phone\xff": "private", "phone\ufffd": "visible"},
		{"items": []any{map[string]any{"phone\xff": "private"}}},
	} {
		err := db.Transaction(ctx, func(tx context.Context) error {
			return j.Append(tx, audit.Entry{
				Kind: audit.Created, Resource: "orders", RecordID: "7",
				After: fields, Masked: []string{"phone\ufffd"},
			})
		})
		if !errors.Is(err, audit.ErrInvalid) {
			t.Fatalf("ambiguous snapshot key: %v", err)
		}
	}
}

func TestFractionalMicrosecondBounds(t *testing.T) {
	ctx, j, _ := local(t)
	check(t, j.Log(ctx, audit.Event("order.exported")))
	p, err := j.List(ctx, audit.Filter{})
	check(t, err)
	at := p.Entries[0].CreatedAt.Add(time.Nanosecond)
	p, err = j.List(ctx, audit.Filter{From: at})
	check(t, err)
	if len(p.Entries) != 0 {
		t.Error("returned event before inclusive From")
	}
	p, err = j.List(ctx, audit.Filter{Until: at})
	check(t, err)
	if len(p.Entries) != 1 {
		t.Error("lost event before exclusive Until")
	}
}

// Some SQL collations match these values despite their different case.
// Exact event filters must behave the same on all supported databases.
func checkExactFilters(t *testing.T, ctx context.Context, j *audit.Journal) {
	t.Helper()
	for _, f := range []audit.Filter{
		{Kind: "RECORD.UPDATED"},
		{Source: "API"},
		{Outcome: "SUCCESS"},
		{Action: "REPRICE"},
		{GroupID: "BATCH"},
		{Actor: "USERS/15"},
		{Scope: "SHOP/1"},
		{Resource: "ORDERS"},
	} {
		p, err := j.List(ctx, f)
		check(t, err)
		if len(p.Entries) != 0 {
			t.Errorf("non-exact match for %+v", f)
		}
	}
}

func TestPruneAndNestedWritesFollowOuterTransaction(t *testing.T) {
	ctx, j, c := local(t)
	orders := audit.Track[order]("orders").Fields("price")
	check(t, db.Transaction(ctx, func(tx context.Context) error { return orders.Create(tx, j, order{ID: 7, Price: 100}) }))
	_, err := db.Table(c.Prefix+"events").WhereEq("record_id", "7").Update(ctx, db.Values{"created_at": int64(1)})
	check(t, err)
	c.Retention = time.Hour
	rollback := errors.New("abort outer transaction")
	err = db.Transaction(ctx, func(tx context.Context) error {
		n, err := audit.New(c).Prune(tx, 10)
		if err != nil {
			return err
		}
		if n != 1 {
			t.Errorf("prune count = %d", n)
		}
		if err := db.Transaction(tx, func(inner context.Context) error { return orders.Create(inner, j, order{ID: 8}) }); err != nil {
			return err
		}
		return rollback
	})
	if !errors.Is(err, rollback) {
		t.Fatal(err)
	}
	p, err := j.List(ctx, audit.Filter{Snapshots: true})
	check(t, err)
	if len(p.Entries) != 1 || p.Entries[0].RecordID != "7" || p.Entries[0].After["price"] == nil {
		t.Fatalf("rollback did not restore both tables: %+v", p)
	}
}
