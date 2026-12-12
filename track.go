package audit

import (
	"context"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"time"
	"unicode/utf8"

	"go.laravel.com/db"
)

// Event builds a standalone audit or application activity, without a snapshot.
func Event(kind string) Activity { return Activity{entry: Entry{Kind: kind}} }

type Activity struct{ entry Entry }

func (a Activity) Subject(resource, id string) Activity {
	a.entry.Resource, a.entry.RecordID = resource, id
	return a
}
func (a Activity) Source(source string) Activity   { a.entry.Source = source; return a }
func (a Activity) Actor(actor Actor) Activity      { a.entry.Actor = actor; return a }
func (a Activity) Action(action string) Activity   { a.entry.Action = action; return a }
func (a Activity) Scope(scope string) Activity     { a.entry.Scope = scope; return a }
func (a Activity) Outcome(outcome string) Activity { a.entry.Outcome = outcome; return a }
func (a Activity) Group(id string) Activity        { a.entry.GroupID = id; return a }
func (a Activity) Metadata(key string, value any) Activity {
	a.entry.Metadata = maps.Clone(a.entry.Metadata)
	if a.entry.Metadata == nil {
		a.entry.Metadata = make(map[string]any)
	}
	a.entry.Metadata[key] = value
	return a
}

// Log persists an activity on the current connection. Use outside a failed
// transaction to retain a denial, passing only display-safe metadata.
func (j *Journal) Log(ctx context.Context, a Activity) error { return j.Append(ctx, a.entry) }

// Tracker projects only explicitly named Laravel database columns. No
// reflection or serialization of an entire model is used for storage.
type Tracker[T any] struct {
	resource, source, action, group string
	fields, masked                  []string
	key, scope, revision            func(T) string
}

func Track[T any](resource string) Tracker[T] { return Tracker[T]{resource: resource} }

func (t Tracker[T]) Fields(names ...string) Tracker[T] { t.fields = slices.Clone(names); return t }

func (t Tracker[T]) Mask(names ...string) Tracker[T]             { t.masked = slices.Clone(names); return t }
func (t Tracker[T]) Key(key func(T) string) Tracker[T]           { t.key = key; return t }
func (t Tracker[T]) Scope(scope func(T) string) Tracker[T]       { t.scope = scope; return t }
func (t Tracker[T]) Revision(revision func(T) string) Tracker[T] { t.revision = revision; return t }
func (t Tracker[T]) Source(source string) Tracker[T]             { t.source = source; return t }
func (t Tracker[T]) Action(action string) Tracker[T]             { t.action = action; return t }
func (t Tracker[T]) Group(id string) Tracker[T]                  { t.group = id; return t }

func scalar(a any) bool {
	switch x := a.(type) {
	case string:
		return utf8.ValidString(x)
	case nil, bool, time.Time, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
		return true
	}
	return false
}

// value converts named scalars to primitive values. Arbitrary model
// MarshalJSON methods must not determine which data enters the log.
func value(v reflect.Value) (any, error) {
	for v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return nil, nil
		}
		v = v.Elem()
	}
	switch v.Kind() {
	case reflect.String:
		return v.String(), nil
	case reflect.Bool:
		return v.Bool(), nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return v.Int(), nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return v.Uint(), nil
	case reflect.Float32, reflect.Float64:
		return v.Float(), nil
	}
	if t, ok := v.Interface().(time.Time); ok {
		return t.UTC(), nil
	}
	return nil, fmt.Errorf("%w: only scalar columns can be tracked", ErrInvalid)
}

type state struct {
	id, scope, rev string
	fields         map[string]any
}

func (t Tracker[T]) state(row T) (state, error) {
	var out state
	v := reflect.ValueOf(row)
	for v.Kind() == reflect.Pointer {
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return state{}, fmt.Errorf("%w: expected model struct", ErrInvalid)
	}
	if t.key != nil {
		out.id = t.key(row)
	}
	if t.scope != nil {
		out.scope = t.scope(row)
	}
	if t.revision != nil {
		out.rev = t.revision(row)
	}
	if len(t.fields) != 0 {
		out.fields = make(map[string]any, len(t.fields))
	}
	for _, f := range db.Fields(v.Type()) {
		key := f.Column
		tracked := slices.Contains(t.fields, key)
		needID := key == "id" && t.key == nil
		needRevision := key == "revision" && t.revision == nil
		if !tracked && !needID && !needRevision {
			continue
		}
		column, err := v.FieldByIndexErr(f.Index)
		if err != nil || !column.CanInterface() {
			return state{}, fmt.Errorf("%w: unavailable column %s", ErrInvalid, key)
		}
		x, err := value(column)
		if err != nil {
			return state{}, err
		}
		if needID && x != nil {
			out.id = fmt.Sprint(x)
		}
		if needRevision && x != nil {
			out.rev = fmt.Sprint(x)
		}
		if tracked {
			if slices.Contains(t.masked, key) {
				if needID || needRevision {
					return state{}, fmt.Errorf("%w: masked column %s supplies an event header", ErrInvalid, key)
				}
				x = redacted
			}
			out.fields[key] = x
		}
	}
	if len(out.fields) != len(t.fields) || out.id == "" {
		return state{}, fmt.Errorf("%w: unknown or duplicate column or missing key", ErrInvalid)
	}
	for _, key := range t.masked {
		if !slices.Contains(t.fields, key) {
			return state{}, fmt.Errorf("%w: mask must name a tracked column", ErrInvalid)
		}
	}
	return out, nil
}

// Create records the first state of a newly inserted subject.
func (t Tracker[T]) Create(ctx context.Context, j *Journal, row T) error {
	after, err := t.state(row)
	if err != nil {
		return err
	}
	return t.append(ctx, j, Created, state{}, after)
}

// Record accepts the locked pre-image and the stored state after mutation.
// The caller must not mutate the pre-image through shared pointers.
func (t Tracker[T]) Record(ctx context.Context, j *Journal, before, after T) error {
	previous, err := t.state(before)
	if err != nil {
		return err
	}
	current, err := t.state(after)
	if err != nil {
		return err
	}
	if previous.id != current.id {
		return fmt.Errorf("%w: identity changed", ErrInvalid)
	}
	if previous.scope == current.scope && previous.rev == current.rev && sameColumns(before, after) {
		return nil
	}
	if previous.scope != current.scope {
		// The destination must not gain access to values from another organization.
		previous.fields = nil
	} else if reflect.DeepEqual(previous.fields, current.fields) {
		// A real change to untracked or masked values gets a header only.
		previous.fields, current.fields = nil, nil
	}
	return t.append(ctx, j, Updated, previous, current)
}

// Compare the same columns Laravel maps to storage. Loaded relations, ignored
// fields and unexported runtime state are not changes to the business row.
func sameColumns(before, after any) bool {
	a, b := reflect.ValueOf(before), reflect.ValueOf(after)
	for a.Kind() == reflect.Pointer {
		a = a.Elem()
	}
	for b.Kind() == reflect.Pointer {
		b = b.Elem()
	}
	if a.Type() != b.Type() {
		return false
	}
	for _, f := range db.Fields(a.Type()) {
		x, errA := a.FieldByIndexErr(f.Index)
		y, errB := b.FieldByIndexErr(f.Index)
		if errA != nil && errB != nil {
			continue
		}
		if errA != nil || errB != nil || !x.CanInterface() || !y.CanInterface() || !reflect.DeepEqual(x.Interface(), y.Interface()) {
			return false
		}
	}
	return true
}

// Delete terminates a physical record's lifetime. A later Create reusing
// its ID starts an unrelated lifetime.
func (t Tracker[T]) Delete(ctx context.Context, j *Journal, row T) error {
	before, err := t.state(row)
	if err != nil {
		return err
	}
	return t.append(ctx, j, Deleted, before, state{})
}

func (t Tracker[T]) append(ctx context.Context, j *Journal, kind string, before, after state) error {
	current := after
	if kind == Deleted {
		current = before
	}
	return j.Append(ctx, Entry{
		Masked: t.masked, Kind: kind, Resource: t.resource, RecordID: current.id, Scope: current.scope,
		Revision: current.rev, Source: t.source, Action: t.action, GroupID: t.group, Before: before.fields, After: after.fields,
	})
}
