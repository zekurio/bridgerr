package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// HistoryEntry is an audit entry reduced to what its subject may see. The
// message, the logs and the actor's name are never read from the database.
type HistoryEntry struct {
	TS      time.Time
	Event   string
	Outcome string
	// Cause is AuditEntry.Cause, or the actor's type when there is none.
	Cause string
}

// accountEvents are the events that say something about a person's account.
// It is a list of what to show, so a new kind of audit entry stays private
// until somebody adds it here.
const accountEvents = `(event IN ('register','update','suspend','resume','delete','status','adopt','resolve','unlink') OR event LIKE 'action:%')`

// AccountHistory returns what happened to one user's account on one service,
// newest first.
func (s *Store) AccountHistory(ctx context.Context, sub, service string, limit int) ([]HistoryEntry, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT ts, event, outcome, CASE cause WHEN '' THEN actor_type ELSE cause END FROM audit_log
		WHERE user_sub = ? AND service_id = ? AND outcome IN ('ok','error') AND `+accountEvents+`
		ORDER BY id DESC LIMIT ?`, sub, service, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HistoryEntry
	for rows.Next() {
		var e HistoryEntry
		var ts string
		if err := rows.Scan(&ts, &e.Event, &e.Outcome, &e.Cause); err != nil {
			return nil, err
		}
		e.TS = parseTime(ts)
		out = append(out, e)
	}
	return out, rows.Err()
}

// HookStats sums up the hook runs of one service.
type HookStats struct {
	Runs   int
	Errors int
	// P50MS is the median duration; nil when nothing ran.
	P50MS *int64
}

// ServiceHookStats counts the hook runs recorded since the given time. Only
// entries with a duration count: the others record a decision, not a run.
func (s *Store) ServiceHookStats(ctx context.Context, service string, since time.Time) (HookStats, error) {
	const where = ` FROM audit_log WHERE service_id = ? AND ts >= ? AND duration_ms > 0`
	var st HookStats
	from := fmtTime(since)
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(outcome = 'error'), 0)`+where, service, from).Scan(&st.Runs, &st.Errors); err != nil {
		return st, err
	}
	if st.Runs == 0 {
		return st, nil
	}
	var p50 int64
	err := s.db.QueryRowContext(ctx, `SELECT duration_ms`+where+` ORDER BY duration_ms LIMIT 1 OFFSET ?`, service, from, (st.Runs-1)/2).Scan(&p50)
	if errors.Is(err, sql.ErrNoRows) {
		return st, nil // pruned between the two queries
	}
	if err != nil {
		return st, err
	}
	st.P50MS = &p50
	return st, nil
}
