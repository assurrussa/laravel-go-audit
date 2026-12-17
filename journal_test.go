package audit_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/db/mysql"
	"go.laravel.com/db/postgres"
	"go.laravel.com/db/sqlite"

	audit "github.com/assurrussa/laravel-go-audit"
)

type order struct {
	ID       int64
	Price    int64
	Phone    string
	Password string
	Tenant   string
	Revision int64
}

func check(tb testing.TB, err error) {
	tb.Helper()
	if err != nil {
		tb.Fatal(err)
	}
}

func config() audit.Config {
	return audit.Config{
		Prefix: "j" + strings.ToLower(rand.Text()[:8]) + "_",
		ResolveActor: func(context.Context) (audit.Actor, error) {
			return audit.Actor{Namespace: "users", Subject: "15", Kind: "customer"}, nil
		},
		Authorize: func(_ context.Context, e audit.Entry) error {
			if e.Scope == "hidden" {
				return audit.ErrForbidden
			}
			if e.After != nil || e.Before != nil {
				return errors.New("policy received snapshots")
			}
			return nil
		},
	}
}

func fixture(t *testing.T, driver db.Driver, url string) (context.Context, *audit.Journal, audit.Config) {
	t.Helper()
	return storage(t, driver, url, nil)
}

func storage(tb testing.TB, driver db.Driver, url string, listener db.Listener) (context.Context, *audit.Journal, audit.Config) {
	tb.Helper()
	c := config()
	j := audit.New(c)
	conn, err := db.Open(db.Config{URL: url, MaxConnections: 3, Listener: listener}, driver)
	check(tb, err)
	tb.Cleanup(func() { _ = conn.Close() })
	ctx := conn.Context(tb.Context())
	migrations := j.Migrations()
	m := db.Migrator{DB: conn, Migrations: migrations[:1]}
	_, err = m.Migrate(ctx)
	check(tb, err)
	m.Migrations = migrations
	_, err = m.Migrate(ctx)
	check(tb, err)
	count, err := m.Migrate(ctx)
	check(tb, err)
	if count != 0 {
		tb.Fatalf("rerun applied %d migrations", count)
	}
	return ctx, j, c
}

func local(t *testing.T) (context.Context, *audit.Journal, audit.Config) {
	t.Helper()
	return fixture(t, sqlite.Driver, "sqlite:"+filepath.Join(t.TempDir(), "audit.sqlite"))
}

var backends = []struct {
	name, env string
	driver    db.Driver
}{
	{"SQLite", "", sqlite.Driver},
	{"PostgreSQL", "AUDIT_POSTGRES_URL", postgres.Driver},
	{"MySQL", "AUDIT_MYSQL_URL", mysql.Driver},
}

func testURL(tb testing.TB, env string) string {
	tb.Helper()
	if env == "" {
		return "sqlite:" + filepath.Join(tb.TempDir(), "test.sqlite")
	}
	dsn := os.Getenv(env)
	if dsn == "" {
		tb.Skip("set " + env + " to a disposable database")
	}
	return dsn
}

func TestStorage(t *testing.T) {
	for _, test := range backends {
		t.Run(test.name, func(t *testing.T) {
			dsn := testURL(t, test.env)
			ctx, j, c := fixture(t, test.driver, dsn)
			checkPruneHonorsSubjectOrder(t, ctx, j, c)
			checkLongIDsAndMasking(t, ctx, j, c)
			checkOrderLifecycle(t, ctx, j, c)
		})
	}
}

func checkOrderLifecycle(t *testing.T, ctx context.Context, j *audit.Journal, c audit.Config) {
	t.Helper()
	records := audit.Track[order]("orders").Fields("price", "phone").Mask("phone").
		Scope(func(o order) string { return o.Tenant }).Source(audit.API)
	o := order{7, 9007199254740993, "555-0155", "secret!", "shop/1", 1}
	changed := o
	changed.Price++
	changed.Revision++
	subject := audit.Subject("orders", "7")
	if err := records.Create(ctx, j, o); !errors.Is(err, audit.ErrTransaction) {
		t.Fatalf("nontransactional create: %v", err)
	}
	check(t, db.Transaction(ctx, func(tx context.Context) error {
		if err := records.Create(tx, j, o); err != nil {
			return err
		}
		if err := records.Record(tx, j, o, o); err != nil {
			return err
		}
		return records.Group("batch").Action("reprice").Record(tx, j, o, changed)
	}))
	page, err := j.History(ctx, subject)
	check(t, err)
	if len(page.Entries) != 2 {
		t.Fatalf("history: %+v", page)
	}
	e := page.Entries[0]
	checkRepricingEvent(t, ctx, j, c, e)

	check(t, db.Transaction(ctx, func(tx context.Context) error { return records.Delete(tx, j, changed) }))
	if _, err := j.Find(ctx, subject, e.ID); !errors.Is(err, audit.ErrNotFound) {
		t.Fatalf("deleted record: %v", err)
	}
	check(t, db.Transaction(ctx, func(tx context.Context) error { return records.Create(tx, j, o) }))
	page, err = j.History(ctx, subject)
	check(t, err)
	if len(page.Entries) != 1 || page.Entries[0].Lifecycle == e.Lifecycle {
		t.Fatal("reused ID merged two lifetimes")
	}
	active, err := j.IsCurrent(ctx, e)
	check(t, err)
	if active {
		t.Fatal("old lifetime active")
	}
	if _, err := j.Find(ctx, subject, e.ID); !errors.Is(err, audit.ErrNotFound) {
		t.Fatalf("older lifetime: %v", err)
	}
}

func checkRepricingEvent(t *testing.T, ctx context.Context, j *audit.Journal, c audit.Config, e audit.Entry) {
	t.Helper()
	if e.Before["price"] != json.Number("9007199254740993") || e.After["price"] != json.Number("9007199254740994") ||
		e.Revision != "2" || e.Action != "reprice" || e.Actor.Namespace != "users" || e.Actor.Subject != "15" ||
		e.Scope != "shop/1" || e.GroupID != "batch" || e.CreatedAt.Location() != time.UTC ||
		!e.HasVersion || e.After["phone"] != "***" || len(e.Masked) != 1 || e.Masked[0] != "phone" {
		t.Fatalf("event: %+v", e)
	}
	raw, err := db.Table(c.Prefix + "versions").Get[struct {
		EventID                               int64
		BeforeValues, AfterValues, MaskedKeys string
	}](ctx)
	check(t, err)
	for _, r := range raw {
		s := r.BeforeValues + r.AfterValues
		if strings.Contains(s, "secret") || strings.Contains(s, "555-0155") || strings.Contains(s, "password") {
			t.Fatal("private field in persisted payload")
		}
	}
	page, err := j.List(ctx, audit.Filter{
		GroupID: "batch", Actor: "users/15", Scope: "shop/1", Resource: "orders", RecordID: "7",
		Source: audit.API, Outcome: audit.Success, From: e.CreatedAt, Until: e.CreatedAt.Add(time.Hour),
	})
	check(t, err)
	if len(page.Entries) != 1 || page.Entries[0].Before != nil || !page.Entries[0].HasVersion {
		t.Fatalf("headers: %+v", page)
	}
	checkExactFilters(t, ctx, j)
}

func TestTransactionFailures(t *testing.T) {
	ctx, j, c := local(t)
	tracked := audit.Track[order]("orders").Fields("price")
	sentinel := errors.New("outer rollback")
	err := db.Transaction(ctx, func(tx context.Context) error {
		if err := db.Transaction(tx, func(inner context.Context) error {
			return tracked.Create(inner, j, order{ID: 1})
		}); err != nil {
			return err
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("rollback: %v", err)
	}
	cfg := c
	cfg.ResolveActor = func(context.Context) (audit.Actor, error) { return audit.Actor{}, sentinel }
	err = db.Transaction(ctx, func(tx context.Context) error {
		if err := j.Log(tx, audit.Event("business.success")); err != nil {
			return err
		}
		return tracked.Create(tx, audit.New(cfg), order{ID: 1})
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("resolver error: %v", err)
	}
	page, err := j.List(ctx, audit.Filter{})
	check(t, err)
	if len(page.Entries) != 0 {
		t.Fatal("rolled back events visible")
	}
}

func TestActivityAndVisibility(t *testing.T) {
	ctx, j, c := local(t)
	s := audit.Subject("orders", "X")
	activity := audit.Event("order.exported").Subject("orders", "X").Source(audit.CLI).Metadata("format", "csv")
	check(t, j.Log(ctx, activity))
	page, err := j.History(ctx, s)
	check(t, err)
	if len(page.Entries) != 1 || page.Entries[0].Metadata["format"] != "csv" {
		t.Fatalf("missing initial event: %+v", page)
	}
	first := page.Entries[0]
	check(t, db.Transaction(ctx, func(tx context.Context) error {
		return j.Append(tx, audit.Entry{Kind: audit.Updated, Resource: "orders", RecordID: "X", After: map[string]any{"price": 42}})
	}))
	page, err = j.History(ctx, s)
	check(t, err)
	if len(page.Entries) != 2 || first.Lifecycle != page.Entries[0].Lifecycle {
		t.Fatal("lost first activity")
	}
	_, err = j.Find(ctx, s, first.ID)
	check(t, err)
	if _, err := j.Find(ctx, audit.Subject("orders", "x"), first.ID); !errors.Is(err, audit.ErrNotFound) {
		t.Fatalf("subject alias: %v", err)
	}
	check(t, db.Transaction(ctx, func(tx context.Context) error {
		for range 102 {
			if err := j.Log(tx, activity.Scope("hidden")); err != nil {
				return err
			}
		}
		return j.Log(tx, activity.Scope("restricted"))
	}))
	f := audit.Filter{Limit: 1, Authorize: func(_ context.Context, e audit.Entry) error {
		if e.Scope == "restricted" {
			return audit.ErrForbidden
		}
		return nil
	}}
	page, err = j.List(ctx, f)
	check(t, err)
	if len(page.Entries) != 1 || page.Entries[0].Kind != audit.Updated || page.Next == 0 {
		t.Fatalf("first page: %+v", page)
	}
	f.Cursor = page.Next
	page, err = j.List(ctx, f)
	check(t, err)
	if len(page.Entries) != 1 || page.Next != 0 || page.Entries[0].ID != first.ID {
		t.Fatalf("second page: %+v", page)
	}
	c.Authorize = nil
	if _, err := audit.New(c).List(ctx, f); !errors.Is(err, audit.ErrForbidden) {
		t.Fatalf("no access policy: %v", err)
	}
	if err := j.Log(ctx, activity.Metadata("request", order{})); !errors.Is(err, audit.ErrInvalid) {
		t.Fatalf("arbitrary struct in metadata: %v", err)
	}
}

func TestPrune(t *testing.T) {
	ctx, j, c := local(t)
	check(t, db.Transaction(ctx, func(tx context.Context) error {
		for i := range 3 {
			if err := audit.Track[order]("orders").Fields("price").Create(tx, j, order{ID: int64(i + 1)}); err != nil {
				return err
			}
		}
		return nil
	}))
	n, err := j.Prune(ctx, 100)
	check(t, err)
	if n != 0 {
		t.Fatal("unexpected default retention")
	}
	_, err = db.Table(c.Prefix+"events").WhereLt("id", 3).Update(ctx, db.Values{"created_at": int64(1)})
	check(t, err)
	c.Retention = 24 * time.Hour
	pruner := audit.New(c)
	for _, want := range []int64{1, 1, 0} {
		n, err := pruner.Prune(ctx, 1)
		check(t, err)
		if n != want {
			t.Fatalf("pruned %d want %d", n, want)
		}
	}
	for _, suffix := range []string{"events", "versions"} {
		n, err := db.Table(c.Prefix + suffix).Count(ctx)
		check(t, err)
		if n != 1 {
			t.Fatalf("%s left %d", suffix, n)
		}
	}
}

func TestProjectionAndScope(t *testing.T) {
	ctx, j, c := local(t)
	base := audit.Track[order]("orders").Scope(func(o order) string { return o.Tenant })
	a := order{ID: 1, Price: 17, Password: "not-public", Tenant: "tenant/a"}
	b := a
	b.Price = 19
	check(t, db.Transaction(ctx, func(tx context.Context) error {
		if err := base.Create(tx, j, a); err != nil {
			return err
		}
		if err := base.Record(tx, j, a, b); err != nil {
			return err
		}
		return base.Delete(tx, j, b)
	}))
	page, err := j.List(ctx, audit.Filter{Snapshots: true})
	check(t, err)
	if len(page.Entries) != 3 {
		t.Fatalf("header-only events: %+v", page)
	}
	for _, entry := range page.Entries {
		if entry.HasVersion || entry.Before != nil || entry.After != nil {
			t.Fatal("no-allowlist tracker retained data")
		}
	}
	n, err := db.Table(c.Prefix + "versions").Count(ctx)
	check(t, err)
	if n != 0 {
		t.Fatalf("unexpected version rows: %d", n)
	}

	check(t, j.Log(ctx, audit.Event(audit.Viewed).Subject("orders", "1")))
	page, err = j.History(ctx, audit.Subject("orders", "1"))
	check(t, err)
	if len(page.Entries) != 0 {
		t.Fatal("view resurrected a deleted subject")
	}
	records := base.Fields("price")
	b.Tenant = "tenant/b"
	check(t, db.Transaction(ctx, func(tx context.Context) error {
		if err := records.Create(tx, j, a); err != nil {
			return err
		}
		return records.Record(tx, j, a, b)
	}))
	c.Authorize = func(_ context.Context, e audit.Entry) error {
		if e.Scope != "tenant/b" {
			return audit.ErrForbidden
		}
		return nil
	}
	page, err = audit.New(c).History(ctx, audit.Subject("orders", "1"))
	check(t, err)
	if len(page.Entries) != 1 || page.Entries[0].Before != nil || page.Entries[0].After["price"] != json.Number("19") {
		t.Fatalf("new tenant received prior scope data: %+v", page)
	}
	err = db.Transaction(ctx, func(tx context.Context) error {
		return j.Append(tx, audit.Entry{Kind: audit.Updated, Resource: "orders", RecordID: "1", After: map[string]any{"raw": a}})
	})
	if !errors.Is(err, audit.ErrInvalid) {
		t.Fatalf("whole model accepted in low-level snapshot: %v", err)
	}
}

func TestConcurrentActors(t *testing.T) {
	ctx, j, _ := local(t)
	const count = 6
	errs := make(chan error, count)
	for i := range count {
		go func() {
			actor := audit.Actor{Namespace: "worker", Subject: string(rune('a' + i)), Kind: "service"}
			errs <- j.Log(ctx, audit.Event("job.finished").Actor(actor).Source(audit.Queue))
		}()
	}
	for range count {
		check(t, <-errs)
	}
	page, err := j.List(ctx, audit.Filter{Source: audit.Queue})
	check(t, err)
	actors := map[string]bool{}
	for _, e := range page.Entries {
		actors[e.Actor.Subject] = true
	}
	if len(actors) != count {
		t.Fatal("shared state between concurrent events")
	}
}

func checkLongIDsAndMasking(t *testing.T, ctx context.Context, j *audit.Journal, c audit.Config) {
	t.Helper()
	actor := audit.Actor{Namespace: "external", Subject: strings.Repeat("я", 2048), Kind: "user"}
	scope := strings.Repeat("o", 128) + "/" + strings.Repeat("t", 4096)
	recordID := strings.Repeat("r", 5100)
	previous := map[string]any{"phone": "private-before", "label": "***"}
	saved := map[string]any{"phone": "private-after", "label": "***"}
	err := db.Transaction(ctx, func(tx context.Context) error {
		return j.Append(tx, audit.Entry{
			Kind: audit.Updated, Resource: "long_ids", RecordID: recordID, Actor: actor, Scope: scope,
			Before: previous, After: saved, Masked: []string{"phone"},
		})
	})
	check(t, err)
	if previous["phone"] != "private-before" || saved["phone"] != "private-after" {
		t.Fatal("mask changed the input maps")
	}
	p, err := j.List(ctx, audit.Filter{
		Resource: "long_ids", RecordID: recordID, Scope: scope, Actor: "external/" + actor.Subject, Current: true,
	})
	check(t, err)
	if len(p.Entries) != 1 || p.Entries[0].Actor != actor || p.Entries[0].Scope != scope || p.Entries[0].RecordID != recordID {
		t.Fatal("long actor, scope or record ID was truncated")
	}
	e, err := j.Find(ctx, audit.Subject("long_ids", recordID), p.Entries[0].ID)
	check(t, err)
	if len(e.Masked) != 1 || e.Masked[0] != "phone" ||
		e.Before["phone"] != "***" || e.After["phone"] != "***" || e.After["label"] != "***" {
		t.Fatal("missing redaction or literal value lost")
	}
	row, err := db.Table(c.Prefix+"versions").Select("before_values", "after_values").
		WhereEq("event_id", e.ID).First[struct{ BeforeValues, AfterValues string }](ctx)
	check(t, err)
	if strings.Contains(row.BeforeValues+row.AfterValues, "private-") {
		t.Fatal("unredacted data stored")
	}
}
