package audit_test

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"

	audit "github.com/assurrussa/laravel-go-audit"
)

func TestAppendMany(t *testing.T) {
	for _, test := range backends {
		t.Run(test.name, func(t *testing.T) {
			url := testURL(t, test.env)
			events := []audit.Entry{
				{Kind: audit.Created, Resource: "orders", RecordID: "7", After: map[string]any{"price": 1}},
				{
					Kind: audit.Updated, Resource: "orders", RecordID: "7", Action: "reprice", GroupID: "batch",
					Before: map[string]any{"price": 1}, After: map[string]any{"price": 2},
				},
				{Kind: audit.Updated, Resource: "orders", RecordID: "7", Metadata: map[string]any{"count": 1}},
				{Kind: audit.Deleted, Resource: "orders", RecordID: "7", Before: map[string]any{"price": 2}},
				{Kind: audit.Created, Resource: "orders", RecordID: "7", Scope: "shop/2", After: map[string]any{"price": 3}},
				{Kind: audit.Viewed, Resource: "orders", RecordID: "7", Source: audit.Panel},
				{
					Kind: audit.Updated, Resource: "orders", RecordID: "7", Scope: "shop/2", Revision: "2", Source: audit.Queue,
					Before: map[string]any{"price": 3, "secret": "old"}, After: map[string]any{"price": 4, "secret": "new"},
					Masked: []string{"secret"},
				},
				{Kind: audit.Created, Resource: "orders", RecordID: "8", Scope: "hidden", After: map[string]any{"price": 5}},
				{Kind: "import.complete", Actor: audit.Actor{Namespace: "jobs", Subject: "3"}},
			}
			single := writeAndRead(t, test.driver, url, events, false)
			grouped := writeAndRead(t, test.driver, url, events, true)
			if !reflect.DeepEqual(single, grouped) {
				t.Fatalf("Append %#v differs from AppendMany %#v", single, grouped)
			}
			if events[6].After["secret"] != "new" || events[0].Actor != (audit.Actor{}) {
				t.Fatal("input was mutated")
			}
			checkBatchRollback(t, test.driver, url)
		})
	}
}

func writeAndRead(t *testing.T, driver db.Driver, url string, entries []audit.Entry, many bool) []audit.Entry {
	t.Helper()
	ctx, j, c := fixture(t, driver, url)
	check(t, db.Transaction(ctx, func(tx context.Context) error {
		if many {
			return j.AppendMany(tx, entries)
		}
		return appendOneAtATime(tx, j, entries)
	}))
	page, err := j.List(ctx, audit.Filter{Snapshots: true})
	check(t, err)
	if len(page.Entries) != 8 || page.Entries[1].After["secret"] != "***" || page.Entries[1].Before["secret"] != "***" {
		t.Fatalf("masking or read policy failed: %+v", page)
	}
	subject := audit.Subject("orders", "7")
	current, err := j.History(ctx, subject)
	check(t, err)
	if len(current.Entries) != 3 || current.Entries[0].After["price"] != json.Number("4") {
		t.Fatalf("unexpected current history: %+v", current)
	}
	if _, err := j.Find(ctx, subject, page.Entries[7].ID); !errors.Is(err, audit.ErrNotFound) {
		t.Fatalf("older lifetime accessible: %v", err)
	}
	// Compare generated lifetime relationships, independent of random values,
	// timestamps and auto-increment settings.
	lifetimes := map[string]string{"": ""}
	for i := range page.Entries {
		entry := &page.Entries[i]
		if _, ok := lifetimes[entry.Lifecycle]; !ok {
			lifetimes[entry.Lifecycle] = strconv.Itoa(len(lifetimes))
		}
		entry.Lifecycle = lifetimes[entry.Lifecycle]
		entry.ID = 0
		entry.CreatedAt = time.Time{}
	}
	_, err = db.Table(c.Prefix+"events").WhereGt("id", 0).Update(ctx, db.Values{"created_at": 1})
	check(t, err)
	c.Retention = time.Hour
	n, err := audit.New(c).Prune(ctx, 100)
	check(t, err)
	if n != int64(len(entries)) {
		t.Fatalf("pruned %d events, expected %d", n, len(entries))
	}
	assertEmptyJournal(t, ctx, c)
	return page.Entries
}

func appendOneAtATime(ctx context.Context, j *audit.Journal, entries []audit.Entry) error {
	for i := range entries {
		if err := j.Append(ctx, entries[i]); err != nil {
			return err
		}
	}
	return nil
}

func assertEmptyJournal(t *testing.T, ctx context.Context, c audit.Config) {
	t.Helper()
	for _, table := range []string{c.Prefix + "events", c.Prefix + "versions"} {
		n, err := db.Table(table).Count(ctx)
		check(t, err)
		if n != 0 {
			t.Fatalf("%s has %d residual rows", table, n)
		}
	}
}

func checkBatchRollback(t *testing.T, driver db.Driver, url string) {
	t.Helper()
	ctx, j, c := fixture(t, driver, url)
	entries := make([]audit.Entry, 102)
	for i := range entries {
		entries[i] = audit.Entry{Kind: audit.Created, Resource: "orders", RecordID: strconv.Itoa(i), After: map[string]any{"n": i}}
	}
	// The first 100 versions have already reached the database.
	entries[101].Masked = []string{""}
	err := db.Transaction(ctx, func(tx context.Context) error { return j.AppendMany(tx, entries) })
	if !errors.Is(err, audit.ErrInvalid) {
		t.Fatalf("invalid final mask: %v", err)
	}
	assertEmptyJournal(t, ctx, c)
	entries[101].Masked = nil
	stop := errors.New("host rollback")
	err = db.Transaction(ctx, func(tx context.Context) error {
		if err := j.AppendMany(tx, entries); err != nil {
			return err
		}
		return stop
	})
	if !errors.Is(err, stop) {
		t.Fatalf("late rollback: %v", err)
	}
	assertEmptyJournal(t, ctx, c)
	check(t, db.Transaction(ctx, func(tx context.Context) error { return j.AppendMany(tx, entries) }))
	for _, i := range []int{0, 99, 100, 101} {
		page, readErr := j.History(ctx, audit.Subject("orders", strconv.Itoa(i)))
		check(t, readErr)
		if len(page.Entries) != 1 || page.Entries[0].After["n"] != json.Number(strconv.Itoa(i)) {
			t.Fatalf("wrong version for %d: %+v", i, page)
		}
	}
}

func TestAppendManyVersionFailure(t *testing.T) {
	ctx, j, c := local(t)
	_, err := db.Exec(ctx, "CREATE TABLE products (price INTEGER)")
	check(t, err)
	_, err = db.Exec(ctx, "CREATE TRIGGER reject_version BEFORE INSERT ON "+c.Prefix+"versions "+
		"WHEN NEW.event_id > 100 BEGIN SELECT RAISE(ABORT, 'reject version'); END")
	check(t, err)
	entries := make([]audit.Entry, 101)
	for i := range entries {
		entries[i] = audit.Entry{
			Kind: audit.Created, Resource: "products", RecordID: strconv.Itoa(i), After: map[string]any{"price": 3},
		}
	}
	err = db.Transaction(ctx, func(tx context.Context) error {
		if err := db.Table("products").Insert(tx, db.Values{"price": 3}); err != nil {
			return err
		}
		return j.AppendMany(tx, entries)
	})
	if err == nil || !strings.Contains(err.Error(), "reject version") {
		t.Fatalf("version insert error: %v", err)
	}
	assertEmptyJournal(t, ctx, c)
	n, err := db.Table("products").Count(ctx)
	check(t, err)
	if n != 0 {
		t.Fatal("business write survived failed version insert")
	}
}

func TestAppendManyLimits(t *testing.T) {
	var inserts int
	ctx, j, _ := storage(t, sqlite.Driver, testURL(t, ""), func(_ context.Context, q db.ExecutedQuery) {
		if strings.HasPrefix(q.SQL, "insert into") && strings.Contains(q.SQL, "_versions") {
			inserts++
		}
	})
	if err := j.AppendMany(ctx, nil); !errors.Is(err, audit.ErrTransaction) {
		t.Fatalf("empty nontransactional call: %v", err)
	}
	check(t, db.Transaction(ctx, func(tx context.Context) error { return j.AppendMany(tx, nil) }))
	entries := make([]audit.Entry, 103)
	for i := range entries {
		entries[i] = audit.Entry{Kind: audit.Created, Resource: "orders", RecordID: strconv.Itoa(i), After: map[string]any{"n": i}}
	}
	// One full batch, two versions too large to share a batch and one
	// oversized version that is accepted on its own.
	for i, size := range []int{600 << 10, 600 << 10, 2 << 20} {
		entries[100+i].After["text"] = strings.Repeat("x", size)
	}
	check(t, db.Transaction(ctx, func(tx context.Context) error { return j.AppendMany(tx, entries) }))
	if inserts != 4 {
		t.Fatalf("version insert count = %d, want 4", inserts)
	}
	page, err := j.History(ctx, audit.Subject("orders", "102"))
	check(t, err)
	if len(page.Entries) != 1 || page.Entries[0].After["text"] != entries[102].After["text"] {
		t.Fatal("large version truncated")
	}
}

func TestAppendManyActorError(t *testing.T) {
	ctx, _, c := local(t)
	lookupErr := errors.New("actor lookup failed")
	calls := 0
	c.ResolveActor = func(ctx context.Context) (audit.Actor, error) {
		calls++
		if calls == 2 {
			return audit.Actor{}, lookupErr
		}
		return audit.Actor{Namespace: "staff", Subject: "8"}, ctx.Err()
	}
	j := audit.New(c)
	created := audit.Entry{Kind: audit.Created, Resource: "orders", RecordID: "1", After: map[string]any{"price": 1}}
	err := db.Transaction(ctx, func(tx context.Context) error {
		return j.AppendMany(tx, []audit.Entry{created, {Kind: "finished"}})
	})
	if !errors.Is(err, lookupErr) || calls != 2 {
		t.Fatalf("actor resolution returned %v after %d calls", err, calls)
	}
	assertEmptyJournal(t, ctx, c)
}

func TestAppendManyCancellation(t *testing.T) {
	for _, test := range backends {
		t.Run(test.name, func(t *testing.T) {
			var cancel context.CancelFunc
			// Laravel calls the listener synchronously after successful SQL.
			// Leave the transaction context live so we can inspect the first batch.
			ctx, j, c := storage(t, test.driver, testURL(t, test.env), func(_ context.Context, q db.ExecutedQuery) {
				if cancel != nil && strings.HasPrefix(q.SQL, "insert into") && strings.Contains(q.SQL, "_versions") {
					cancel()
				}
			})
			products := c.Prefix + "products"
			_, err := db.Exec(ctx, "CREATE TABLE "+products+" (price INTEGER)")
			check(t, err)
			entries := make([]audit.Entry, 101)
			for i := range entries {
				entries[i] = audit.Entry{
					Kind: audit.Created, Resource: "products", RecordID: strconv.Itoa(i), After: map[string]any{"price": 3},
				}
			}

			var versions int
			err = db.Transaction(ctx, func(tx context.Context) error {
				if err := db.Table(products).Insert(tx, db.Values{"price": 3}); err != nil {
					return err
				}
				child, stop := context.WithCancel(tx)
				defer stop()
				cancel = stop
				writeErr := j.AppendMany(child, entries)
				count, err := db.Table(c.Prefix + "versions").Count(tx)
				if err != nil {
					return err
				}
				versions = count
				return writeErr
			})
			if !errors.Is(err, context.Canceled) || versions != 100 {
				t.Fatalf("expected cancellation after 100 staged versions, got %d and %v", versions, err)
			}
			assertEmptyJournal(t, ctx, c)
			n, err := db.Table(products).Count(ctx)
			check(t, err)
			if n != 0 {
				t.Fatal("business write survived cancellation")
			}
		})
	}
}

// An empty batch never issues SQL. Only the transaction guard can reject a
// context retained after the caller has committed or rolled back.
func TestAppendManyRejectsEndedTransaction(t *testing.T) {
	for _, backend := range backends {
		t.Run(backend.name, func(t *testing.T) {
			ctx, j, cfg := fixture(t, backend.driver, testURL(t, backend.env))
			rollback := errors.New("caller rollback")
			for _, test := range []struct {
				name string
				stop error
			}{{"commit", nil}, {"rollback", rollback}} {
				t.Run(test.name, func(t *testing.T) {
					var checkEnded func()
					err := db.Transaction(ctx, func(tx context.Context) error {
						if err := j.AppendMany(tx, nil); err != nil {
							return err
						}
						checkEnded = func() {
							if err := j.AppendMany(tx, nil); !errors.Is(err, audit.ErrTransaction) {
								t.Errorf("empty batch on ended transaction: %v", err)
							}
							if err := j.AppendMany(tx, []audit.Entry{{Kind: "finished"}}); !errors.Is(err, audit.ErrTransaction) {
								t.Errorf("nonempty batch on ended transaction: %v", err)
							}
						}
						return test.stop
					})
					if !errors.Is(err, test.stop) {
						t.Fatalf("ending transaction: %v", err)
					}
					checkEnded()
					assertEmptyJournal(t, ctx, cfg)
				})
			}
		})
	}
}
