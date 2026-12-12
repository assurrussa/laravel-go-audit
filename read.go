package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"go.laravel.com/db"
)

// Filter selects events newest first. From is inclusive, Until exclusive.
// Actor uses namespace/subject. Authorize can further narrow Config.Authorize.
type Filter struct {
	Resource, RecordID, Kind, Action, Source, Outcome, Actor, GroupID, Scope string
	From, Until                                                              time.Time
	Cursor                                                                   int64
	Limit                                                                    int
	Current, Snapshots                                                       bool
	Authorize                                                                Policy
}

// Next is an exclusive cursor, zero when there is no next page.
type Page struct {
	Entries []Entry
	Next    int64
}

type Option func(*Filter)

func Limit(n int) Option     { return func(f *Filter) { f.Limit = n } }
func Cursor(id int64) Option { return func(f *Filter) { f.Cursor = id } }

// History returns the current lifetime with the corresponding snapshots.
func (j *Journal) History(ctx context.Context, subject SubjectRef, opts ...Option) (Page, error) {
	f := Filter{}
	for _, o := range opts {
		if o == nil {
			return Page{}, fmt.Errorf("%w: nil history option", ErrInvalid)
		}
		o(&f)
	}
	f.Current, f.Snapshots = true, true
	f.Resource, f.RecordID = subject.Resource, subject.RecordID
	return j.List(ctx, f)
}

type eventRow struct {
	ID, CreatedAt                                                                          int64
	Kind, Resource, RecordID, Action, Source, Outcome, GroupID, Scope, Revision, Lifecycle string
	ActorNamespace, ActorSubject, ActorKind, Metadata                                      string
	HasVersion                                                                             bool
}

func (r eventRow) header() Entry {
	return Entry{
		ID: r.ID, Kind: r.Kind, Resource: r.Resource, RecordID: r.RecordID,
		Action: r.Action, Source: r.Source, Outcome: r.Outcome, GroupID: r.GroupID,
		Scope: r.Scope, Revision: r.Revision, Lifecycle: r.Lifecycle,
		Actor:      Actor{r.ActorNamespace, r.ActorSubject, r.ActorKind},
		HasVersion: r.HasVersion, CreatedAt: time.UnixMicro(r.CreatedAt).UTC(),
	}
}

func decode(raw string, target *map[string]any) error {
	d := json.NewDecoder(strings.NewReader(raw))
	d.UseNumber()
	return d.Decode(target)
}

// Stored timestamps lie on a microsecond grid. Round both ends of the
// half-open interval upward so a sub-microsecond bound keeps its meaning.
func ceilMicro(t time.Time) int64 {
	n := t.UnixMicro()
	if t.Nanosecond()%1000 != 0 {
		n++
	}
	return n
}

func (j *Journal) headers(f Filter, lifecycle string, id int64) *db.Query {
	q := db.Table(j.events).Select("id", "created_at", "kind", "resource", "record_id", "actor_namespace",
		"actor_subject", "actor_kind", "action", "source", "outcome", "group_id", "scope", "revision",
		"lifecycle", "has_version", "metadata").OrderByDesc("id")
	if f.Resource != "" && f.RecordID != "" {
		q = q.WhereEq("subject_key", Subject(f.Resource, f.RecordID).key())
	}
	for _, condition := range []struct{ k, v string }{
		{"resource", f.Resource},
		{"record_id", f.RecordID},
		{"kind", f.Kind},
		{"action", f.Action},
		{"source", f.Source},
		{"outcome", f.Outcome},
		{"group_id", f.GroupID},
		{"scope", f.Scope},
		{"lifecycle", lifecycle},
	} {
		if condition.v != "" {
			q = q.WhereEq(condition.k, condition.v)
		}
	}
	if f.Actor != "" {
		namespace, subject, _ := strings.Cut(f.Actor, "/")
		q = q.WhereEq("actor_namespace", namespace).WhereEq("actor_subject", subject)
	}
	if id != 0 {
		q = q.WhereEq("id", id)
	}
	if f.Cursor != 0 {
		q = q.WhereLt("id", f.Cursor)
	}
	if !f.From.IsZero() {
		q = q.WhereGe("created_at", ceilMicro(f.From))
	}
	if !f.Until.IsZero() {
		q = q.WhereLt("created_at", ceilMicro(f.Until))
	}
	return q
}

func (j *Journal) fillVersions(ctx context.Context, entries []Entry) error {
	targets := make(map[int64]*Entry)
	ids := make([]int64, 0, len(entries))
	for i := range entries {
		if entries[i].HasVersion {
			targets[entries[i].ID] = &entries[i]
			ids = append(ids, entries[i].ID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	rows, err := db.Table(j.versions).WhereIn("event_id", ids).Get[struct {
		EventID                               int64
		BeforeValues, AfterValues, MaskedKeys string
	}](ctx)
	if err != nil {
		return err
	}
	if len(rows) != len(ids) {
		return ErrNotFound
	}
	for _, r := range rows {
		target := targets[r.EventID]
		if err := json.Unmarshal([]byte(r.MaskedKeys), &target.Masked); err != nil {
			return err
		}
		if err := decode(r.BeforeValues, &target.Before); err != nil {
			return err
		}
		if err := decode(r.AfterValues, &target.After); err != nil {
			return err
		}
	}
	return nil
}

// List checks access on bounded batches of headers before counting visible
// rows. Only visible events on this page can cause a version payload read.
func (j *Journal) List(ctx context.Context, f Filter) (Page, error) {
	return j.read(ctx, f, 0)
}

func (j *Journal) read(ctx context.Context, f Filter, id int64) (Page, error) {
	if err := j.validate(); err != nil {
		return Page{}, err
	}
	if j.cfg.Authorize == nil {
		return Page{}, ErrForbidden
	}
	if f.Limit == 0 {
		f.Limit = 20
	}
	if f.Limit < 1 || f.Limit > 100 || f.Cursor < 0 || (!f.Until.IsZero() && !f.From.IsZero() && !f.Until.After(f.From)) {
		return Page{}, fmt.Errorf("%w: filter", ErrInvalid)
	}
	if f.Actor != "" {
		namespace, subject, _ := strings.Cut(f.Actor, "/")
		if namespace == "" || subject == "" {
			return Page{}, fmt.Errorf("%w: actor", ErrInvalid)
		}
	}
	page := Page{Entries: make([]Entry, 0, f.Limit)}
	ctx = db.Writer(ctx)
	var lifecycle string
	if f.Current {
		s := Subject(f.Resource, f.RecordID)
		if !s.valid() {
			return Page{}, fmt.Errorf("%w: current subject", ErrInvalid)
		}
		var err error
		lifecycle, err = j.latest(ctx, s, false, "")
		if err != nil {
			return Page{}, err
		}
		if lifecycle == "" {
			return page, nil
		}
	}

	const chunk = 100
scan:
	for {
		rows, err := j.headers(f, lifecycle, id).Limit(chunk).Get[eventRow](ctx)
		if err != nil {
			return Page{}, err
		}
		for _, r := range rows {
			e := r.header()
			f.Cursor = e.ID
			// SQL equality can be accent- or case-insensitive. Never broaden
			// an explicit tenant or actor restriction at the policy boundary.
			if f.Scope != "" && e.Scope != f.Scope || f.Actor != "" && e.Actor.Namespace+"/"+e.Actor.Subject != f.Actor ||
				f.Resource != "" && e.Resource != f.Resource || f.RecordID != "" && e.RecordID != f.RecordID ||
				f.Kind != "" && e.Kind != f.Kind || f.Action != "" && e.Action != f.Action ||
				f.Source != "" && e.Source != f.Source || f.Outcome != "" && e.Outcome != f.Outcome ||
				f.GroupID != "" && e.GroupID != f.GroupID || f.Current && e.Lifecycle != lifecycle {
				continue
			}
			err := j.cfg.Authorize(ctx, e)
			if err == nil && f.Authorize != nil {
				err = f.Authorize(ctx, e)
			}
			if errors.Is(err, ErrForbidden) {
				continue
			}
			if err != nil {
				return Page{}, err
			}
			if len(page.Entries) == f.Limit {
				page.Next = page.Entries[len(page.Entries)-1].ID
				break scan
			}
			if err := decode(r.Metadata, &e.Metadata); err != nil {
				return Page{}, err
			}
			page.Entries = append(page.Entries, e)
		}
		if len(rows) < chunk {
			break
		}
	}
	if f.Snapshots {
		if err := j.fillVersions(ctx, page.Entries); err != nil {
			return Page{}, err
		}
	}
	if f.Current && len(page.Entries) > 0 {
		// Authorization can consult the application's live row. If it was
		// replaced during this read, its grant cannot cover the old payload.
		current, err := j.IsCurrent(ctx, page.Entries[0])
		if err != nil {
			return Page{}, err
		}
		if !current {
			return Page{Entries: []Entry{}}, nil
		}
	}
	return page, nil
}

// Find returns an authorized version or event from this subject's current
// lifetime. A denied event is indistinguishable from a missing event.
func (j *Journal) Find(ctx context.Context, s SubjectRef, id int64) (Entry, error) {
	if id <= 0 {
		return Entry{}, ErrNotFound
	}
	page, err := j.read(ctx, Filter{Resource: s.Resource, RecordID: s.RecordID, Current: true, Snapshots: true, Limit: 1}, id)
	if err != nil {
		return Entry{}, err
	}
	if len(page.Entries) == 0 {
		return Entry{}, ErrNotFound
	}
	return page.Entries[0], nil
}

// IsCurrent compares an event header to the current lifetime without loading
// snapshots. Intended for use inside a read policy, not as an access grant.
func (j *Journal) IsCurrent(ctx context.Context, entry Entry) (bool, error) {
	if err := j.validate(); err != nil {
		return false, err
	}
	s := Subject(entry.Resource, entry.RecordID)
	if !s.valid() || entry.Lifecycle == "" {
		return false, nil
	}
	current, err := j.latest(db.Writer(ctx), s, false, "")
	return current == entry.Lifecycle, err
}
