# Laravel Go Audit

Use `github.com/assurrussa/laravel-go-audit` to record application events and selected versions of database records. A site, HTTP API, CLI, queue worker and administrative panel can share a journal. The module requires Go 1.27.4 or newer and Laravel Go v0.4.0 or newer.

Run the [standalone SQLite example](examples/standalone/main.go) with `go run ./examples/standalone`. It installs migrations, inserts a product, changes its price and reads both versions. The journal keeps only the price. The application retains its private note.

## Install and authorize

```sh
go get github.com/assurrussa/laravel-go-audit@v0.1.0
```

Applications upgrading from Laravel Go v0.3.0 should review the [Laravel Go v0.4.0 upgrade guide](https://github.com/laravel/go-framework/blob/v0.4.0/docs/upgrade.md#v0-4-0). The framework now [detects completed transactions](https://github.com/laravel/go-framework/commit/b8c32fdda8a7bcb80f16455e2a28aeb91460c5c4). Existing journal tables and the Audit API are unchanged.

Use a single immutable journal per table prefix. Supply a trusted actor resolver and a read policy. The following callbacks belong to the host application.

```go
import "github.com/assurrussa/laravel-go-audit"

journal := audit.New(audit.Config{
    ResolveActor: resolveVerifiedActor,
    Authorize:    authorizeEvent,
})
migrations = append(migrations, journal.Migrations()...)
```

Register the migrations once in the Laravel application's migration list. Apply them to each writer database that should own a journal. The default tables are `audit_events` and `audit_versions`. Set `Config.Prefix` before migrating to replace `audit_`. Use a letter followed by up to 24 letters, numbers or underscores. A change of prefix requires an explicit data migration. Removing the integration leaves stored data intact.

`ResolveActor(context.Context) (audit.Actor, error)` supplies a namespace, subject and kind from verified identity. Namespaces distinguish accounts with the same ID in different systems. Actor subjects can occupy up to 4096 UTF-8 bytes, scope strings up to 8192 and record IDs up to 65535. A trusted background job can provide its own service identity. Never take an actor, organization, action source or group ID directly from a submitted form.

`Authorize(context.Context, audit.Entry) error` checks each event header. It must verify current subject access, any historical organization boundary in `Entry.Scope`, and permission to read the configured snapshots. Return `audit.ErrForbidden` to omit an event or another error to stop reading. Reads require this policy even when a caller supplies an additional filter. A nil read policy makes the journal write-only. The policy receives neither application metadata nor snapshot payloads.

## Record a change

Configure field names using Laravel database columns. `db.Fields` resolves snake case, embedded fields and explicit `db` tags. The default identity column is `id`, and `revision` is read when present. Use `Key`, `Revision` and `Scope` callbacks for application-specific identity and tenancy.

```go
orders := audit.Track[Order]("orders").
    Fields("status", "total", "phone").
    Mask("phone").
    Scope(orderOrganization).
    Source(audit.API)

err := db.Transaction(ctx, func(tx context.Context) error {
    before, err := loadOrderForUpdate(tx, id)
    if err != nil {
        return err
    }
    after, err := updateAndReloadOrder(tx, before, input)
    if err != nil {
        return err
    }
    return orders.Action("confirm").Record(tx, journal, before, after)
})
```

The host owns business permissions, validation and the row lock. Use the same transaction context for the business write and the journal. Keep the original state intact, including any shared pointers, and reload the final stored state after hooks. Return the journal error to the transaction so a failure also rolls back the business mutation. For batch writes reuse one server-generated `Group` ID and call the tracker once per changed row.

Call `Create(tx, journal, saved)` after insertion and `Delete(tx, journal, original)` after physical deletion. A new creation starts a new lifetime even when the database reuses an ID. For soft deletion and restoration use updates or the trusted `Append` API with distinct event names. Record the transitions at every entry point. Direct SQL and uninstrumented model writes are outside journal coverage.

A tracker without `Fields` records event headers only. Masked fields are replaced before storage. The tracker rejects a mask on an automatically extracted ID or revision because its value would still appear in the event header. If these columns are sensitive, provide a safe public identifier or revision via the corresponding callback. Each version records the affected field names in `Entry.Masked`. Exclude those keys from restoration even if an application subsequently changes its masking policy. A literal display value alone cannot identify a masked field. Changes only to ignored fields or loaded relationships produce no event. If only hidden values differ, the tracker stores a header without a snapshot. A change of scope never copies the original organization's values into the destination's snapshot.

Use `Journal.Append` only inside a trusted adapter with an explicit allowlist. Pass already projected values as `Before` and `After`. Scalar fields, maps and lists of projected values are supported. Whole structs, including request payloads and application models, are rejected. Nested collections should carry stable item IDs and positions. Only an active transaction may append versions or record mutations.

## Append several trusted entries

Use `Journal.AppendMany` for a bulk command whose adapter already builds trusted `[]audit.Entry` projections. The same allowlists, actor resolution, snapshot rules and access policies as `Append` apply. Supply a shared, server-generated `GroupID` to link the changes in the journal. The host owns command deduplication.

```go
err := db.Transaction(ctx, func(tx context.Context) error {
    // Lock, validate, update and reload the affected rows in this transaction.
    entries, err := updatePricesAndProject(tx, prices)
    if err != nil {
        return err
    }
    return journal.AppendMany(tx, entries)
})
```

An active transaction is required even for an empty slice or activity-only batch. After commit or rollback, reusing its context returns `audit.ErrTransaction`. This also applies to an empty slice, which executes no queries. Return any error to the enclosing transaction, including when an earlier portion has already reached the database. A second attempt needs fresh snapshots. No extra migration or worker is required.

Each header is written in input order with its own generated ID and lifetime checks. Only version payloads are grouped. Each insert holds up to 100 versions (400 bound parameters) and targets at most 1 MiB of encoded snapshot and mask data. A larger individual version is written alone, subject to the same database limits as `Append`. For large commands the host can pass multiple bounded slices within one transaction.

All versions are available when `AppendMany` returns successfully. Use `Append` for immediate visibility between entries, for example when an actor resolver reads a previous snapshot. Keep using the tracker when it owns field selection and change detection.

### Measure the journal

Run `go test -run '^$' -bench '^BenchmarkAppend$/.*/^1000$/^Update$/' -benchtime=21x -benchmem .` to compare the two methods for 1,000 updates with existing lifetimes. Use `-bench '^BenchmarkAppend$'` to include creations, larger payloads and other sizes. The SQL suites use the disposable databases described below. Each benchmark uses new prefixed tables and commits one transaction per operation. The listener counts completed queries, including transaction boundaries. The timings include the journal and commit, excluding input preparation, setup, business writes and queue delays.

## Audit other activity

```go
err := journal.Log(ctx,
    audit.Event("order.exported").
        Subject("orders", "1042").
        Scope("organization/12").
        Source(audit.CLI).
        Metadata("format", "xlsx"),
)
```

Use `audit.Event(audit.Viewed)` for optional views. Explicit activities do not create versions. Choose a separate event name and `Outcome(audit.Denied)` or `Outcome(audit.Failure)` when recording a denial or failure. Log it outside a rolled-back business transaction if the event should survive. Metadata accepts explicitly selected scalar values only. Keep secrets, request bodies and raw errors out of the journal.

## Read and retain

```go
subject := audit.Subject("orders", "1042")
page, err := journal.History(ctx, subject, audit.Limit(20))
```

History reads only the current lifetime. Continue with `audit.Cursor(page.Next)` when the cursor is nonzero. `Find(ctx, subject, eventID)` returns one authorized entry from that lifetime. Unknown and inaccessible events share `audit.ErrNotFound`. Snapshot numbers decode as `json.Number`.

`List(ctx, audit.Filter{Actor: "users/15", Source: audit.API})` reads event headers and scalar metadata. `Snapshots` explicitly requests payloads. Other filters include resource, record ID, kind, action, outcome, group ID, scope and UTC time range. String filters are exact even on case-insensitive databases. From is inclusive and Until is exclusive. The page size defaults to 20 and is limited to 100. Both the configured policy and any narrower `Filter.Authorize` run before pagination. A general journal can contain older lifetimes and deleted objects. Use `Journal.IsCurrent` in the policy if the reader may only see active subjects. Enforce field-level restrictions before exposing data through an API.

Retention defaults to unlimited. A trusted maintenance command can set `Config.Retention` and call `journal.Prune(ctx, 250)` until it returns zero, stopping on error. Each call permanently removes up to the requested number of expired headers and their snapshots together, with a maximum batch size of 500. If clocks disagree, a change marker may expire before an earlier event on the same record. Pruning keeps the marker until the earlier event also expires so that deleted records stay out of current history. No automatic scheduler or worker is installed.

## Verification

Use golangci-lint v2.15.0 or run `make lint-install` to install that version under the local `.cache` directory. Run `make fmt` to format Go files and `make lint` to validate the configuration and check all packages, including tests and the standalone example.

Run `make check` for formatting checks, lint, vet, race tests and an isolated consumer. The consumer requires Python 3 and the ordinary dependency cache populated by the preceding Go tests. It builds a temporary module archive, installs it through a local Go proxy in a clean module without replacements and verifies the standalone example. Its candidate version is local to the test.

SQLite runs by default. Set `AUDIT_POSTGRES_URL` and `AUDIT_MYSQL_URL` to disposable databases for both SQL suites. Each run creates test tables with unique prefixes and uses the normal Laravel migration ledger.
