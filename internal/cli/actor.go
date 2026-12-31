package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/LuD1161/SimpleChange/internal/attrib"
	"github.com/LuD1161/SimpleChange/internal/store"
)

// Manual actor rows (docs/adr/0022-incremental-attribution.md, section 5):
// a person's statement of who a principal was over a time range, for what
// the records alone cannot say (a shared IAM user, a vendor's account).
// They are applied when attribution is read and never change a stored
// answer, so setting or revoking one is shown by the next read.

type actorSetOpts struct {
	common
	by, principal, actor, from, to, reason string
	json                                   bool
}

type actorListOpts struct {
	common
	all  bool
	json bool
}

type actorRevokeOpts struct {
	common
	by string
	id int64
}

func actorCommands() []*Command {
	return []*Command{
		{
			Name: "actor set",
			Summary: "Record that a principal (an IAM user, role, session ARN, access key or account) was a given actor over a time range. Attribution applies the row when it reads a change, over whatever the records say, at high confidence with the rule manual, and keeps what the records alone said in the evidence. " +
				"Rows are never edited or deleted, only revoked; --by is required.",
			Example: "simple-change actor set --by admin@example.com --principal arn:aws:iam::111111111111:user/build-bot --actor person:carol@example.com --from 2026-11-01 --to 2026-11-15 --reason \"covering for bob\"",
			flags: func(fs *flag.FlagSet) any {
				o := &actorSetOpts{}
				o.register(fs)
				fs.StringVar(&o.by, "by", "", "who is setting the row, for the audit trail (required)")
				fs.StringVar(&o.principal, "principal", "", "IAM user ARN, role ARN, session ARN, access key ID or 12-digit account ID (required)")
				fs.StringVar(&o.actor, "actor", "", "the actor, as kind:id: person:<email or name>, repo:<owner/name> or automation:<name> (service:<name> is the same) (required)")
				fs.StringVar(&o.from, "from", "", "start of the range, inclusive: a date (2026-11-01, UTC midnight) or RFC 3339 time; empty for no start")
				fs.StringVar(&o.to, "to", "", "end of the range, exclusive: a date or RFC 3339 time; empty for no end")
				fs.StringVar(&o.reason, "reason", "", "why, in a few words; shown in the evidence")
				fs.BoolVar(&o.json, "json", false, "print the stored row as JSON")
				return o
			},
			run: runActorSet,
		},
		{
			Name:    "actor list",
			Summary: "List the manual actor rows in force, or with --all every row ever set, revoked ones included, with who set and revoked each.",
			Example: "simple-change actor list --all",
			flags: func(fs *flag.FlagSet) any {
				o := &actorListOpts{}
				o.register(fs)
				fs.BoolVar(&o.all, "all", false, "include revoked rows")
				fs.BoolVar(&o.json, "json", false, "print the rows as JSON lines")
				return o
			},
			run: runActorList,
		},
		{
			Name:    "actor revoke",
			Summary: "Revoke a manual actor row by its id (from actor list). The row stays in the audit trail with who revoked it and when; attribution stops applying it at the next read.",
			Example: "simple-change actor revoke --by admin@example.com --id 3",
			flags: func(fs *flag.FlagSet) any {
				o := &actorRevokeOpts{}
				o.register(fs)
				fs.StringVar(&o.by, "by", "", "who is revoking the row, for the audit trail (required)")
				fs.Int64Var(&o.id, "id", 0, "the row's id, as actor list prints it (required)")
				return o
			},
			run: runActorRevoke,
		},
	}
}

// manualStore opens the command's database store as store.ManualActors;
// the JSONL snapshot keeps none. writable is set by the commands that
// write rows (set, revoke): they refuse a store a newer binary migrated.
func (e *env) manualStore(c *common, writable bool) (store.ManualActors, func(), error) {
	d, err := e.openDB(c, openRead)
	if err != nil {
		return nil, nil, err
	}
	if d == nil {
		return nil, nil, usageError{"manual actor rows need a database store (the default SQLite file, sqlite:// or postgres://), not --db jsonl"}
	}
	if writable {
		if err := checkWritable(e.ctx, d); err != nil {
			d.Close()
			return nil, nil, err
		}
	}
	m, ok := d.(store.ManualActors)
	if !ok {
		d.Close()
		return nil, nil, usageError{"this store does not keep manual actor rows yet; run simple-change db migrate"}
	}
	return m, d.Close, nil
}

// parseRangeBound reads --from or --to: empty for no bound, a date
// (YYYY-MM-DD, midnight UTC) or an RFC 3339 time.
func parseRangeBound(flagName, s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t.UTC(), nil
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, usageError{fmt.Sprintf("--%s %q: want a date (2006-01-02) or an RFC 3339 time", flagName, s)}
	}
	return t.UTC(), nil
}

type manualJSON struct {
	ID            int64      `json:"id"`
	Principal     string     `json:"principal"`
	PrincipalKind string     `json:"principal_kind"`
	ActorKind     string     `json:"actor_kind"`
	ActorID       string     `json:"actor_id"`
	From          *time.Time `json:"from,omitempty"`
	To            *time.Time `json:"to,omitempty"`
	Reason        string     `json:"reason,omitempty"`
	SetBy         string     `json:"set_by"`
	SetAt         time.Time  `json:"set_at"`
	RevokedBy     string     `json:"revoked_by,omitempty"`
	RevokedAt     *time.Time `json:"revoked_at,omitempty"`
}

func toManualJSON(m store.ManualActor) manualJSON {
	opt := func(t time.Time) *time.Time {
		if t.IsZero() {
			return nil
		}
		return &t
	}
	return manualJSON{ID: m.ID, Principal: m.Principal, PrincipalKind: m.PrincipalKind, ActorKind: m.ActorKind, ActorID: m.ActorID,
		From: opt(m.From), To: opt(m.To), Reason: m.Reason, SetBy: m.SetBy, SetAt: m.SetAt, RevokedBy: m.RevokedBy, RevokedAt: opt(m.RevokedAt)}
}

func runActorSet(e *env, o any) (err error) {
	opts := o.(*actorSetOpts)
	defer func() { e.writeTelemetry(&opts.common, "", nil, nil, err) }()
	if opts.by == "" || opts.principal == "" || opts.actor == "" {
		return usageError{"actor set needs --by, --principal and --actor"}
	}
	kind, principal, err := attrib.ClassifyPrincipal(opts.principal)
	if err != nil {
		return usageError{"--principal: " + err.Error()}
	}
	actorKind, actorID, err := attrib.ParseManualActor(opts.actor)
	if err != nil {
		return usageError{"--actor: " + err.Error()}
	}
	from, err := parseRangeBound("from", opts.from)
	if err != nil {
		return err
	}
	to, err := parseRangeBound("to", opts.to)
	if err != nil {
		return err
	}
	if !from.IsZero() && !to.IsZero() && !to.After(from) {
		return usageError{"--to must be after --from"}
	}
	st, closeStore, err := e.manualStore(&opts.common, true)
	if err != nil {
		return err
	}
	defer closeStore()
	row := store.ManualActor{Principal: principal, PrincipalKind: kind, ActorKind: string(actorKind), ActorID: actorID,
		From: from, To: to, Reason: opts.reason, SetBy: opts.by, SetAt: e.now().UTC()}
	id, err := st.PutManualActor(e.ctx, opts.org, row)
	if err != nil {
		return err
	}
	row.ID = id
	if kind == attrib.PrincipalRole {
		_, _ = fmt.Fprintln(e.stderr, "simple-change: warning: a row on a role covers every session of that role in the range; use it only for a role one actor uses")
	}
	if kind == attrib.PrincipalAccount {
		_, _ = fmt.Fprintln(e.stderr, "simple-change: warning: a row on an account covers every call from that account in the range that no more specific row matches")
	}
	if opts.json {
		return json.NewEncoder(e.stdout).Encode(toManualJSON(row))
	}
	_, err = fmt.Fprintf(e.stdout, "manual row %d: %s %s was %s:%s%s\n", id, kind, principal, actorKind, actorID, rangeText(from, to))
	return err
}

func rangeText(from, to time.Time) string {
	switch {
	case !from.IsZero() && !to.IsZero():
		return " from " + from.Format(time.RFC3339) + " to " + to.Format(time.RFC3339)
	case !from.IsZero():
		return " from " + from.Format(time.RFC3339)
	case !to.IsZero():
		return " until " + to.Format(time.RFC3339)
	}
	return " (all of time)"
}

func runActorList(e *env, o any) (err error) {
	opts := o.(*actorListOpts)
	defer func() { e.writeTelemetry(&opts.common, "", nil, nil, err) }()
	st, closeStore, err := e.manualStore(&opts.common, false)
	if err != nil {
		return err
	}
	defer closeStore()
	rows, err := st.ManualActors(e.ctx, opts.org, opts.all)
	if err != nil {
		return err
	}
	if opts.json {
		enc := json.NewEncoder(e.stdout)
		for _, r := range rows {
			if err := enc.Encode(toManualJSON(r)); err != nil {
				return err
			}
		}
		return nil
	}
	if len(rows) == 0 {
		_, err = fmt.Fprintln(e.stdout, "no manual actor rows")
		return err
	}
	tw := tabwriter.NewWriter(e.stdout, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "ID\tPRINCIPAL\tACTOR\tRANGE\tSET BY\tSTATUS\tREASON")
	for _, r := range rows {
		status := "in force"
		if r.RevokedBy != "" {
			status = "revoked by " + r.RevokedBy + " at " + r.RevokedAt.Format(time.RFC3339)
		}
		_, _ = fmt.Fprintf(tw, "%d\t%s\t%s:%s\t%s\t%s at %s\t%s\t%s\n", r.ID, r.Principal, r.ActorKind, r.ActorID,
			strings.TrimSpace(rangeText(r.From, r.To)), r.SetBy, r.SetAt.Format(time.RFC3339), status, r.Reason)
	}
	return tw.Flush()
}

func runActorRevoke(e *env, o any) (err error) {
	opts := o.(*actorRevokeOpts)
	defer func() { e.writeTelemetry(&opts.common, "", nil, nil, err) }()
	if opts.by == "" {
		return usageError{"actor revoke needs --by"}
	}
	id := opts.id
	if id <= 0 {
		return usageError{"actor revoke needs --id, the row id from actor list"}
	}
	st, closeStore, err := e.manualStore(&opts.common, true)
	if err != nil {
		return err
	}
	defer closeStore()
	if err := st.RevokeManualActor(e.ctx, opts.org, id, opts.by, e.now().UTC()); err != nil {
		if errors.Is(err, store.ErrManualActorNotFound) || errors.Is(err, store.ErrManualActorRevoked) {
			return usageError{fmt.Sprintf("actor revoke %d: %v", id, err)}
		}
		return err
	}
	_, err = fmt.Fprintf(e.stdout, "manual row %d revoked\n", id)
	return err
}
