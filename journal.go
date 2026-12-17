// Package audit records application events and authorized record versions
// through the current Laravel Go database connection.
package audit

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"go.laravel.com/db"
	"go.laravel.com/schema"
)

const (
	Panel    = "panel"
	API      = "api"
	CLI      = "cli"
	Queue    = "queue"
	Workflow = "workflow"
	MCP      = "mcp"
	Success  = "success"
	Denied   = "denied"
	Failure  = "error"
	Created  = "record.created"
	Updated  = "record.updated"
	Deleted  = "record.deleted"
	Viewed   = "record.viewed"
)

const (
	colKind     = "kind"
	colResource = "resource"
	colAction   = "action"
	colSource   = "source"
	colOutcome  = "outcome"
	colGroupID  = "group_id"
	colRevision = "revision"
)

var (
	ErrForbidden   = errors.New("audit: access denied")
	ErrNotFound    = errors.New("audit: entry not found")
	ErrTransaction = errors.New("audit: record changes require an active transaction")
	ErrInvalid     = errors.New("audit: invalid input")
	validPrefix    = regexp.MustCompile("^[a-zA-Z][a-zA-Z0-9_]{0,24}$")
)

// Actor identifies a verified participant, independently of the delivery channel.
type Actor struct{ Namespace, Subject, Kind string }

// Policy checks event headers, never snapshot contents. Return ErrForbidden
// to omit an entry, or another error to fail the entire read.
type Policy func(context.Context, Entry) error

type Config struct {
	Prefix       string
	ResolveActor func(context.Context) (Actor, error)
	Authorize    Policy
	// Retention disables pruning at zero. Pruning is always explicitly invoked.
	Retention time.Duration
}

type Journal struct {
	cfg              Config
	events, versions string
}

func New(c Config) *Journal {
	if c.Prefix == "" {
		c.Prefix = "audit_"
	}
	return &Journal{cfg: c, events: c.Prefix + "events", versions: c.Prefix + "versions"}
}

func (j *Journal) validate() error {
	if j == nil || !validPrefix.MatchString(j.cfg.Prefix) || j.cfg.Retention < 0 {
		return fmt.Errorf("%w: configuration", ErrInvalid)
	}
	return nil
}

// Migrations returns the journal's additive Laravel migrations. Register once per prefix.
func (j *Journal) Migrations() []db.Migration {
	table := func(order, name string, create func(*schema.Blueprint)) db.Migration {
		return db.Migration{
			Name: "2026_12_13_0000" + order + "_create_" + name,
			Run: func(ctx context.Context) error {
				if err := j.validate(); err != nil {
					return err
				}
				return schema.Create(ctx, name, create)
			},
		}
	}
	return []db.Migration{
		table("01", j.events, func(t *schema.Blueprint) {
			t.ID()
			for _, name := range []string{
				colKind, colResource, colAction, colSource, colOutcome, colGroupID, colRevision, "actor_namespace", "actor_kind",
			} {
				t.String(name)
			}
			t.Text("record_id")
			t.Text("actor_subject")
			t.Text("scope")
			t.String("subject_key").Length(64)
			t.String("lifecycle").Length(64)
			t.BigInteger("created_at")
			t.Boolean("has_version")
			t.Boolean("is_change")
			t.LongText("metadata")
			t.Index("subject_key", "id")
			t.Index("created_at", "id")
			t.Index(colGroupID, "id")
		}),
		table("02", j.versions, func(t *schema.Blueprint) {
			t.BigInteger("event_id").Primary()
			t.LongText("before_values")
			t.LongText("after_values")
			t.LongText("masked_keys")
		}),
	}
}

// Entry is the low-level, trusted server API. Before and After contain
// already projected and masked values, never a model or HTTP request.
type Entry struct {
	ID                                                int64
	Kind, Resource, RecordID, Action, Source, Outcome string
	GroupID, Scope, Revision, Lifecycle               string
	Actor                                             Actor
	CreatedAt                                         time.Time
	HasVersion                                        bool
	Metadata                                          map[string]any
	Before, After                                     map[string]any
	// Masked lists redacted top-level fields in the stored version.
	Masked []string
}

type SubjectRef struct{ Resource, RecordID string }

func Subject(resource, id string) SubjectRef { return SubjectRef{resource, id} }

// A binary digest keeps subjects distinct even under case-insensitive SQL collations.
func (s SubjectRef) key() string {
	digest := sha256.Sum256([]byte(s.Resource + "\x00" + s.RecordID))
	return hex.EncodeToString(digest[:])
}

func (s SubjectRef) valid() bool {
	return s.Resource != "" && s.RecordID != "" && !strings.ContainsRune(s.Resource+s.RecordID, 0)
}

func validText(s string) bool { return !strings.ContainsRune(s, 0) && utf8.ValidString(s) }

func (j *Journal) identify(ctx context.Context, e *Entry) error {
	if e.Actor == (Actor{}) && j.cfg.ResolveActor != nil {
		actor, err := j.cfg.ResolveActor(ctx)
		if err != nil {
			return err
		}
		e.Actor = actor
	}
	if e.Actor.Namespace == "" || strings.Contains(e.Actor.Namespace, "/") || e.Actor.Subject == "" || e.Kind == "" {
		return fmt.Errorf("%w: event kind and verified actor are required", ErrInvalid)
	}
	if e.Source == "" {
		e.Source = API
	}
	if e.Outcome == "" {
		e.Outcome = Success
	}
	// TEXT columns carry long external IDs. The indexed subject digest
	// stays bounded and byte-exact even on case-insensitive databases.
	if len(e.Actor.Subject) > 4096 || len(e.Scope) > 8192 || len(e.RecordID) > 65535 ||
		!validText(e.Actor.Subject) || !validText(e.Scope) || !validText(e.RecordID) {
		return fmt.Errorf("%w: identifier exceeds storage limit", ErrInvalid)
	}
	for _, value := range []string{
		e.Actor.Namespace, e.Actor.Kind, e.Kind, e.Resource, e.Source, e.Outcome, e.Action, e.Revision, e.GroupID,
	} {
		if len(value) > 255 || !validText(value) {
			return fmt.Errorf("%w: invalid event header", ErrInvalid)
		}
	}
	return nil
}

func (j *Journal) latest(ctx context.Context, s SubjectRef, lock bool, missing string) (string, error) {
	q := db.Table(j.events).Select(colKind, "lifecycle").WhereEq("subject_key", s.key()).
		WhereEq("is_change", true).OrderByDesc("id").Limit(1)
	if lock {
		q = q.LockForUpdate()
	}
	rows, err := q.Get[struct{ Kind, Lifecycle string }](ctx)
	if err == nil && len(rows) == 0 {
		// Auditing can be enabled for existing records before their first
		// tracked write. Keep activity on that record, even after pruning
		// an older change marker. Concurrent first activities agree on a key.
		prior, readErr := db.Table(j.events).Select("lifecycle").WhereEq("subject_key", s.key()).
			OrderByDesc("id").Limit(1).Get[struct{ Lifecycle string }](ctx)
		if readErr != nil {
			return "", readErr
		}
		if len(prior) > 0 {
			return prior[0].Lifecycle, nil
		}
		return missing, nil
	}
	if err != nil || rows[0].Kind == Deleted {
		return "", err
	}
	return rows[0].Lifecycle, nil
}

// Reject whole application structs and data with custom serializers at the
// storage boundary. Limit recursion so a cyclic map cannot exhaust the stack.
func snapshot(v any, depth int) bool {
	if depth > 32 {
		return false
	}
	switch x := v.(type) {
	case map[string]any:
		for key, item := range x {
			if !validText(key) || !snapshot(item, depth+1) {
				return false
			}
		}
	case []map[string]any:
		for _, item := range x {
			if !snapshot(item, depth+1) {
				return false
			}
		}
	case []any:
		for _, item := range x {
			if !snapshot(item, depth+1) {
				return false
			}
		}
	case []string:
		for _, item := range x {
			if !utf8.ValidString(item) {
				return false
			}
		}
	case json.Number:
	default:
		return scalar(x)
	}
	return true
}

const redacted = "***"

// maskFields never modifies a caller's map and never adds a missing field.
func maskFields(values map[string]any, keys []string) map[string]any {
	if len(keys) == 0 {
		return values
	}
	result := maps.Clone(values)
	for _, key := range keys {
		if _, ok := result[key]; ok {
			result[key] = redacted
		}
	}
	return result
}

// Project and encode the entire snapshot before inserting its event header.
func versionValues(e Entry) (db.Values, int, error) {
	for _, key := range e.Masked {
		if key == "" || !validText(key) {
			return nil, 0, fmt.Errorf("%w: invalid mask key", ErrInvalid)
		}
	}
	before := maskFields(e.Before, e.Masked)
	after := maskFields(e.After, e.Masked)
	if !snapshot(before, 0) || !snapshot(after, 0) {
		return nil, 0, fmt.Errorf("%w: invalid snapshot key or projected value", ErrInvalid)
	}
	maskedJSON, err := json.Marshal(e.Masked)
	if err != nil {
		return nil, 0, err
	}
	beforeJSON, err := json.Marshal(before)
	if err != nil {
		return nil, 0, err
	}
	afterJSON, err := json.Marshal(after)
	if err != nil {
		return nil, 0, err
	}
	return db.Values{
		"before_values": string(beforeJSON),
		"after_values":  string(afterJSON),
		"masked_keys":   string(maskedJSON),
	}, len(beforeJSON) + len(afterJSON) + len(maskedJSON), nil
}

// Append inserts a single trusted event. Versioned writes and record mutations
// must run in the same transaction as the caller's locked business write.
// Always return an Append error from that transaction.
func (j *Journal) Append(ctx context.Context, e Entry) error {
	if err := j.validate(); err != nil {
		return err
	}
	return j.appendEntry(ctx, e, nil)
}

func (j *Journal) appendEntry(ctx context.Context, e Entry, batch *versionBatch) error {
	versioned := e.Before != nil || e.After != nil
	change := versioned || strings.HasPrefix(e.Kind, "record.") && e.Kind != Viewed
	if change && !db.InTransaction(ctx) {
		return ErrTransaction
	}
	s := Subject(e.Resource, e.RecordID)
	if (change || e.RecordID != "") && !s.valid() {
		return fmt.Errorf("%w: missing subject", ErrInvalid)
	}
	if err := j.identify(ctx, &e); err != nil {
		return err
	}
	if change && e.Outcome != Success {
		return fmt.Errorf("%w: unsuccessful change", ErrInvalid)
	}
	for key, value := range e.Metadata {
		if !validText(key) || !scalar(value) {
			return fmt.Errorf("%w: invalid metadata key or scalar value", ErrInvalid)
		}
	}
	metadata, err := json.Marshal(e.Metadata)
	if err != nil {
		return err
	}
	var version db.Values
	var size int
	if versioned {
		version, size, err = versionValues(e)
		if err != nil {
			return err
		}
	}
	ctx = db.Writer(ctx)
	lifecycle := ""
	if s.valid() && e.Kind != Created {
		lifecycle, err = j.latest(ctx, s, change, s.key())
		if err != nil {
			return err
		}
	}
	if change && lifecycle == "" {
		lifecycle = rand.Text()
	}
	id, err := db.Table(j.events).InsertGetID(ctx, db.Values{
		colKind: e.Kind, colResource: e.Resource, "record_id": e.RecordID,
		"actor_namespace": e.Actor.Namespace, "actor_subject": e.Actor.Subject, "actor_kind": e.Actor.Kind,
		colAction: e.Action, colSource: e.Source, colOutcome: e.Outcome,
		colGroupID: e.GroupID, "scope": e.Scope, colRevision: e.Revision,
		"subject_key": s.key(), "lifecycle": lifecycle,
		"created_at": time.Now().UTC().UnixMicro(), "is_change": change, "has_version": versioned, "metadata": string(metadata),
	})
	if err != nil || !versioned {
		return err
	}
	version["event_id"] = id
	if batch != nil {
		return batch.add(ctx, version, size)
	}
	return db.Table(j.versions).Insert(ctx, version)
}
