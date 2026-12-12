// Command standalone demonstrates a database-backed application with no panel or HTTP server.
package main

import (
	"context"
	"fmt"
	"log"
	"os"

	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/schema"

	audit "github.com/assurrussa/laravel-go-audit"
)

type Product struct {
	ID          int64
	Price       int64
	PrivateNote string
}

func main() {
	if err := run(context.Background()); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context) error {
	conn, err := db.Open(db.Config{URL: "sqlite::memory:", MaxConnections: 1}, sqlite.Driver)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	ctx = conn.Context(ctx)

	// A command with a fixed, trusted service identity. A web app should
	// resolve the principal and its grants from its own request context.
	journal := audit.New(audit.Config{
		ResolveActor: func(context.Context) (audit.Actor, error) {
			return audit.Actor{Namespace: "service", Subject: "catalog", Kind: "service"}, nil
		},
		Authorize: func(_ context.Context, entry audit.Entry) error {
			if entry.Resource != "products" || entry.Scope != "shop/1" {
				return audit.ErrForbidden
			}
			return nil
		},
	})
	migrations := append(journal.Migrations(), db.Migration{
		Name: "2026_12_13_010000_demo_products",
		Run: func(ctx context.Context) error {
			return schema.Create(ctx, "products", func(t *schema.Blueprint) {
				t.ID()
				t.BigInteger("price")
				t.String("private_note")
			})
		},
	})
	if _, err := (db.Migrator{DB: conn, Migrations: migrations}).Migrate(ctx); err != nil {
		return err
	}

	products := audit.Track[Product]("products").Fields("price").Source(audit.CLI).
		Scope(func(Product) string { return "shop/1" })
	err = db.Transaction(ctx, func(tx context.Context) error {
		id, err := db.Table("products").InsertGetID(tx, db.Values{"price": 100, "private_note": "internal"})
		if err != nil {
			return err
		}
		p, err := db.Table("products").Find[Product](tx, id)
		if err != nil {
			return err
		}
		return products.Create(tx, journal, p)
	})
	if err != nil {
		return err
	}
	err = db.Transaction(ctx, func(tx context.Context) error {
		old, err := db.Table("products").LockForUpdate().Find[Product](tx, 1)
		if err != nil {
			return err
		}
		if _, err := db.Table("products").WhereEq("id", old.ID).Update(tx, db.Values{"price": 150}); err != nil {
			return err
		}
		saved, err := db.Table("products").Find[Product](tx, old.ID)
		if err != nil {
			return err
		}
		return products.Record(tx, journal, old, saved)
	})
	if err != nil {
		return err
	}
	page, err := journal.History(ctx, audit.Subject("products", "1"), audit.Limit(10))
	if err != nil {
		return err
	}
	if len(page.Entries) != 2 {
		return fmt.Errorf("expected two entries, got %d", len(page.Entries))
	}
	for _, event := range page.Entries {
		_, err := fmt.Fprintf(os.Stdout, "%s %s/%s price=%v\n",
			event.Kind, event.Actor.Namespace, event.Actor.Subject, event.After["price"])
		if err != nil {
			return err
		}
	}
	return nil
}
