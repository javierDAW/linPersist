package main

import (
	"sort"

	"github.com/jarmidaw/linpersist/internal/core"
)

// ADR-0015 governs the diff semantics. This file is the pure
// computation: load prev + curr from disk happens in main.go.
//
// Identity of a record for diff purposes is the tuple
// (host_id, module, site_class, locus). Two records with the same
// identity are "the same artifact across two collections";
// content_norm_sha256 then distinguishes Δ (changed) from = (idem).
//
// Line-oriented modules (cron, sudoers, passwd, pam, authorized_keys...)
// emit one record per line, so an identity holds a LIST of records. Within
// it, records with equal content are matched first; what is left over is
// paired as changed, and the surplus is added or removed.
//
// Hosts present in only one side are surfaced as a single
// host-level row (HostsDisappeared / HostsAppeared) rather than
// exploding into N per-record annotations. Container churn on a
// 100-host fleet would otherwise drown the diff.

// recIdentity is the canonical key for matching records across
// prev and curr. The fields are the four dimensions the agent
// guarantees are stable across re-collections of the same logical
// artifact.
type recIdentity struct {
	hostID    string
	module    string
	siteClass string
	locus     string
}

func identityOf(r core.Record) recIdentity {
	return recIdentity{
		hostID:    r.HostID,
		module:    r.Module,
		siteClass: r.SiteClass,
		locus:     r.Locus,
	}
}

// RecordPair couples a record's prev and curr versions, used for
// the Δ (changed) annotation. By construction prev.identity ==
// curr.identity. Reasons says what differs: "content", or, with equal
// content, the state around it (see stateChanges).
type RecordPair struct {
	Prev    core.Record
	Curr    core.Record
	Reasons []string
}

// HostChange summarises a host-level appearance / disappearance.
// RecordCount is the number of records the host had on the side
// where it was present (prev for Disappeared, curr for Appeared).
type HostChange struct {
	HostID      string
	HostSample  string // hostname (if --include-hostname was set) or host_id
	RecordCount int
}

// DiffSet is the output of ComputeDiff. It is the input to the
// rendering layer (text in this file, HTML in render.go later).
type DiffSet struct {
	// Per-record entries for hosts present in both sides.
	Added   []core.Record // present in curr only
	Removed []core.Record // present in prev only
	Changed []RecordPair  // present in both, content or security state differs
	// Records present in both sides with identical content_norm,
	// kept as a count rather than a slice -- the analyst only
	// needs the absolute number for context.
	UnchangedCount int

	// Host-level rows: a host whose entire record set appears or
	// disappears between prev and curr. These suppress the
	// per-record + / - entries that would otherwise saturate.
	HostsDisappeared []HostChange
	HostsAppeared    []HostChange

	// Incomplete lists module runs that failed on either side. Records of
	// that module may show as removed or added only because of it.
	Incomplete []CollectionFailure

	// Totals for the header line of each rendered query.
	PrevTotal int
	CurrTotal int
}

// ComputeDiff produces a DiffSet from two record slices. The order
// of inputs in each slice is irrelevant; the function is
// deterministic.
//
// Algorithm:
//
//  1. Partition both sides into "host present in both" and "host
//     present in one only".
//  2. For per-host records, index by identityOf. Walk curr first
//     to classify Added / Changed / Unchanged; whatever remains in
//     the prev index after that pass is Removed.
//  3. For host-level appearances / disappearances, count records
//     for each side.
//
// All slices in the returned DiffSet are sorted deterministically
// so that two runs with identical inputs produce byte-identical
// rendered output.
func ComputeDiff(prev, curr []core.Record) DiffSet {
	prevHosts, currHosts := hostsIn(prev), hostsIn(curr)
	prev, prevFails := splitCollection(prev)
	curr, currFails := splitCollection(curr)

	// Hosts present in only one side -> host-level rows.
	disappeared := setMinus(prevHosts, currHosts)
	appeared := setMinus(currHosts, prevHosts)

	// Build per-record indexes only for hosts in both sides.
	prevIdx := indexByIdentity(prev, disappeared)
	currIdx := indexByIdentity(curr, appeared)

	var ds DiffSet
	seen := map[CollectionFailure]bool{}
	for _, c := range append(prevFails, currFails...) {
		if !seen[c] { // the same module usually fails on both sides
			seen[c] = true
			ds.Incomplete = append(ds.Incomplete, c)
		}
	}
	ds.PrevTotal = len(prev)
	ds.CurrTotal = len(curr)

	for id, currRecs := range currIdx {
		added, removed, changed, same := matchIdentity(prevIdx[id], currRecs)
		ds.Added = append(ds.Added, added...)
		ds.Removed = append(ds.Removed, removed...)
		ds.Changed = append(ds.Changed, changed...)
		ds.UnchangedCount += same
		delete(prevIdx, id)
	}
	// Anything left in prevIdx exists only in prev -> Removed.
	for _, prevRecs := range prevIdx {
		ds.Removed = append(ds.Removed, prevRecs...)
	}

	ds.HostsDisappeared = hostChanges(prev, disappeared)
	ds.HostsAppeared = hostChanges(curr, appeared)

	sortRecords(ds.Added)
	sortRecords(ds.Removed)
	sortPairs(ds.Changed)
	sortHostChanges(ds.HostsDisappeared)
	sortHostChanges(ds.HostsAppeared)

	return ds
}

// hostsIn returns the set of distinct host_ids present in records.
func hostsIn(records []core.Record) map[string]struct{} {
	out := make(map[string]struct{})
	for _, r := range records {
		if r.HostID == "" {
			continue
		}
		out[r.HostID] = struct{}{}
	}
	return out
}

// setMinus returns the elements of a not present in b.
func setMinus(a, b map[string]struct{}) map[string]struct{} {
	out := make(map[string]struct{})
	for k := range a {
		if _, ok := b[k]; !ok {
			out[k] = struct{}{}
		}
	}
	return out
}

// indexByIdentity builds an identity -> record map for records
// whose host_id is NOT in excludeHosts. The exclusion lets us
// skip records of hosts handled at the host-level.
func indexByIdentity(records []core.Record, excludeHosts map[string]struct{}) map[recIdentity][]core.Record {
	out := make(map[recIdentity][]core.Record, len(records))
	for _, r := range records {
		if _, skip := excludeHosts[r.HostID]; skip {
			continue
		}
		id := identityOf(r)
		out[id] = append(out[id], r)
	}
	return out
}

// matchIdentity compares the records of one identity across the two sides.
func matchIdentity(prev, curr []core.Record) (added, removed []core.Record, changed []RecordPair, same int) {
	sortRecords(prev)
	sortRecords(curr)
	byContent := map[string][]core.Record{}
	for _, p := range prev {
		byContent[p.ContentNormSHA256] = append(byContent[p.ContentNormSHA256], p)
	}
	for _, c := range curr {
		q := byContent[c.ContentNormSHA256]
		if len(q) == 0 {
			added = append(added, c)
			continue
		}
		byContent[c.ContentNormSHA256] = q[1:]
		if why := stateChanges(q[0], c); len(why) > 0 {
			changed = append(changed, RecordPair{Prev: q[0], Curr: c, Reasons: why})
		} else {
			same++
		}
	}
	for _, p := range prev {
		if q := byContent[p.ContentNormSHA256]; len(q) > 0 {
			removed = append(removed, q[0])
			byContent[p.ContentNormSHA256] = q[1:]
		}
	}
	for len(added) > 0 && len(removed) > 0 {
		changed = append(changed, RecordPair{Prev: removed[0], Curr: added[0], Reasons: []string{"content"}})
		added, removed = added[1:], removed[1:]
	}
	return added, removed, changed, same
}

// volatileSignals change with the clock or the process table, not with the
// artifact, so they never make a record "changed".
var volatileSignals = map[string]bool{
	core.SignalRecentMtime7d: true, core.SignalRecentMtime30d: true,
	core.SignalRecentCtime7d: true, core.SignalRecentCtime30d: true,
	core.SignalRecentTargetMtime7d: true, core.SignalLiveProcessAttached: true,
}

// stateChanges lists what differs between two records with equal content:
// the payload behind an untouched crontab line was swapped, a package file
// no longer verifies, a file became writable...
func stateChanges(prev, curr core.Record) []string {
	var why []string
	if prev.ExecTargetSHA256 != "" && curr.ExecTargetSHA256 != "" && prev.ExecTargetSHA256 != curr.ExecTargetSHA256 {
		why = append(why, "exec_target content")
	}
	if prev.Mode != curr.Mode {
		why = append(why, "mode")
	}
	if prev.OwnerUID != nil && curr.OwnerUID != nil && *prev.OwnerUID != *curr.OwnerUID {
		why = append(why, "owner")
	}
	had, has := sigSet(prev.Signals), sigSet(curr.Signals)
	for _, s := range curr.Signals {
		if _, ok := had[s]; !ok && !volatileSignals[s] {
			why = append(why, "+"+s)
		}
	}
	for _, s := range prev.Signals {
		if _, ok := has[s]; !ok && !volatileSignals[s] {
			why = append(why, "-"+s)
		}
	}
	return why
}

// hostChanges counts records per host for hosts in the change set.
// Used for HostsDisappeared (records in prev) and HostsAppeared
// (records in curr).
func hostChanges(records []core.Record, hosts map[string]struct{}) []HostChange {
	if len(hosts) == 0 {
		return nil
	}
	count := make(map[string]int, len(hosts))
	sample := make(map[string]string, len(hosts))
	for _, r := range records {
		if _, in := hosts[r.HostID]; !in {
			continue
		}
		count[r.HostID]++
		if sample[r.HostID] == "" {
			sample[r.HostID] = hostKey(r)
		}
	}
	out := make([]HostChange, 0, len(count))
	for h, n := range count {
		out = append(out, HostChange{
			HostID:      h,
			HostSample:  sample[h],
			RecordCount: n,
		})
	}
	return out
}

// sortRecords orders a record slice deterministically by
// (host_id, module, site_class, locus, content_norm_sha256).
func sortRecords(rs []core.Record) {
	sort.SliceStable(rs, func(i, j int) bool {
		a, b := rs[i], rs[j]
		if a.HostID != b.HostID {
			return a.HostID < b.HostID
		}
		if a.Module != b.Module {
			return a.Module < b.Module
		}
		if a.SiteClass != b.SiteClass {
			return a.SiteClass < b.SiteClass
		}
		if a.Locus != b.Locus {
			return a.Locus < b.Locus
		}
		return a.ContentNormSHA256 < b.ContentNormSHA256
	})
}

// sortPairs orders changed-record pairs by the curr side's
// identity, mirroring the per-record sort order so the rendered
// output reads consistently.
func sortPairs(ps []RecordPair) {
	sort.SliceStable(ps, func(i, j int) bool {
		a, b := ps[i].Curr, ps[j].Curr
		if a.HostID != b.HostID {
			return a.HostID < b.HostID
		}
		if a.Module != b.Module {
			return a.Module < b.Module
		}
		if a.SiteClass != b.SiteClass {
			return a.SiteClass < b.SiteClass
		}
		if a.Locus != b.Locus {
			return a.Locus < b.Locus
		}
		return a.ContentNormSHA256 < b.ContentNormSHA256
	})
}

// sortHostChanges orders host-level rows by host_id for a stable
// rendering.
func sortHostChanges(hs []HostChange) {
	sort.Slice(hs, func(i, j int) bool { return hs[i].HostID < hs[j].HostID })
}
