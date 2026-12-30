package core

import "time"

// SchemaVersion is the current value of the schema_v field embedded in
// every emitted Record. Bump on any breaking change to field semantics,
// renames, removals, or hash inputs. Adding a new optional field is NOT
// a breaking change and does not require a bump.
const SchemaVersion = 1

// Record is the canonical NDJSON payload emitted by the agent.
//
// Field tags use omitempty for optional fields so that absent values
// disappear from the on-wire JSON rather than being serialized as null.
// This keeps downstream stacking simple: "field missing" and "field null"
// never need to be treated as distinct values.
//
// Required fields (always emitted): SchemaV, HostID, CollectedAt,
// AgentVersion, Module, SiteClass, MITRE, Locus.
type Record struct {
	SchemaV      int       `json:"schema_v"`
	HostID       string    `json:"host_id"`
	HostMeta     HostMeta  `json:"host_meta"`
	CollectedAt  time.Time `json:"collected_at"`
	AgentVersion string    `json:"agent_version"`
	AgentCommit  string    `json:"agent_commit,omitempty"`

	Module    string   `json:"module"`
	SiteClass string   `json:"site_class"`
	MITRE     []string `json:"mitre"`
	Locus     string   `json:"locus"`
	// LocusLinkTarget is the raw readlink(2) value when Locus is a symlink.
	// The file metadata and hashes then describe the resolved target. Filled
	// centrally by the emit sink.
	LocusLinkTarget string `json:"locus_link_target,omitempty"`

	OwnerUID *uint32    `json:"owner_uid,omitempty"`
	OwnerGID *uint32    `json:"owner_gid,omitempty"`
	Mode     string     `json:"mode,omitempty"`
	MTime    *time.Time `json:"mtime,omitempty"`
	CTime    *time.Time `json:"ctime,omitempty"`
	ATime    *time.Time `json:"atime,omitempty"`
	Size     *int64     `json:"size,omitempty"`

	ContentSHA256     string `json:"content_sha256,omitempty"`
	ContentNormSHA256 string `json:"content_norm_sha256,omitempty"`
	ContentSnippet    string `json:"content_snippet,omitempty"`

	ExecTarget          string `json:"exec_target,omitempty"`
	ExecTargetSHA256    string `json:"exec_target_sha256,omitempty"`
	ExecTargetPkg       string `json:"exec_target_pkg,omitempty"`
	ExecTargetPkgStatus string `json:"exec_target_pkg_status,omitempty"`
	ExecTargetSigned    *bool  `json:"exec_target_signed,omitempty"`

	// Relations carries structured trigger/dependency edges this artifact
	// declares to OTHER units or paths, for backend / Q12 chain
	// reconstruction (NOT a Q7 verdict input). Each entry is a
	// "Key=Value" string, e.g. "OnFailure=evil.service",
	// "PathModified=/tmp/.trigger", "Unit=payload.service". Populated by
	// the systemd module; empty (omitted) for every other module. The
	// payload arm of a trigger→payload chain is flagged independently by
	// the exec/orphan rules; this field lets the backend join the
	// innocuous-looking trigger unit to it.
	Relations []string `json:"relations,omitempty"`

	Signals []string      `json:"signals,omitempty"`
	Errors  []RecordError `json:"errors,omitempty"`

	// FullExecLine is the UNTRUNCATED logical command line a module lifted
	// (a cron line, a systemd ExecStart=, a profile.d body line). It is
	// TRANSIENT — never serialized (json:"-") — and exists only so the emit
	// sink can run the Tier-B behavioral grammars (core/behavioral.go) over
	// the full line, since ContentSnippet is capped at 256 bytes and a long
	// dropper's "| sh" tail can sit past the cap. Modules that lift exec
	// content set it where they set ContentSnippet; others leave it empty.
	FullExecLine string `json:"-"`
}

// RecordError describes a non-fatal collection error scoped to a single
// field of a single Record. Code mirrors a POSIX errno where applicable
// (EACCES, ENOENT, EPERM); for non-errno errors use a short upper-snake
// identifier (e.g. PARSE_ERROR, TIMEOUT).
type RecordError struct {
	Field string `json:"field"`
	Code  string `json:"code"`
	Msg   string `json:"msg,omitempty"`
}

// HostMeta is the per-host envelope appended to every Record.
//
// Hostname is intentionally omitted by default. Operators who control
// the transport channel and want plaintext hostnames must opt in via
// the --include-hostname flag, which sets Hostname in addition to
// HostnameHash.
type HostMeta struct {
	Hostname     string   `json:"hostname,omitempty"`
	HostnameHash string   `json:"hostname_hash"`
	OSID         string   `json:"os_id,omitempty"`
	OSVersion    string   `json:"os_version,omitempty"`
	Kernel       string   `json:"kernel,omitempty"`
	Arch         string   `json:"arch,omitempty"`
	BootID       string   `json:"boot_id,omitempty"`
	Tags         []string `json:"tags,omitempty"`
	// PkgMgr is the package manager the provenance resolver detected
	// (dpkg/rpm/apk/pacman/portage), or "none" when no supported manager
	// was found. When "none", the non_package_path / package_file_tampered
	// discriminators are INERT on this host — every exec_target resolves
	// Unknown — so a clean Q7 run does not mean "nothing unmanaged found",
	// it means the ownership oracle was unavailable. The backend/analyst
	// MUST read this field before trusting an empty non-package result.
	PkgMgr string `json:"pkg_mgr,omitempty"`
	// ProvenanceRegime is the trust state of the ownership oracle on this
	// host: owned-db-present / pkg-mgr-none / build-error / timeout-degraded
	// / disabled (see core.Regime*). non_package_path and an empty Q7 mean
	// OPPOSITE things across these states — a blind or degraded oracle either
	// floods non_package_path or silently resolves Unknown — so the backend
	// MUST down-weight findings on any host whose regime is not
	// owned-db-present. Empty only on captures predating the field.
	ProvenanceRegime string `json:"provenance_regime,omitempty"`
}
