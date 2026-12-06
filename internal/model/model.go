package model

import "time"

// NodeType defines the valid node types in the Rakos graph (Ontology v2).
type NodeType string

const (
	NodeHost       NodeType = "HOST"
	NodeVHost      NodeType = "VHOST"
	NodeSubnet     NodeType = "SUBNET"
	NodeService    NodeType = "SERVICE"
	NodeEndpoint   NodeType = "ENDPOINT"
	NodeIdentity   NodeType = "IDENTITY"
	NodeSecret     NodeType = "SECRET"
	NodeCredential NodeType = "CREDENTIAL" // Retained for backward compatibility (v0.1-v0.4)
	NodeFinding    NodeType = "FINDING"
	NodeArtifact   NodeType = "ARTIFACT"
)

// FindingCategory classifies findings without splitting the FINDING node type.
type FindingCategory string

const (
	CategoryVuln      FindingCategory = "VULN"
	CategoryPrivEsc   FindingCategory = "PRIVESC"
	CategoryADAbuse   FindingCategory = "AD_ABUSE"
	CategoryMisconfig FindingCategory = "MISCONFIG"
)

// RelationType defines the directed edge (relationship) types between nodes.
type RelationType string

const (
	RelResolvesTo        RelationType = "RESOLVES_TO"         // VHOST -> HOST
	RelInSubnet          RelationType = "IN_SUBNET"           // HOST -> SUBNET
	RelReachableVia      RelationType = "REACHABLE_VIA"       // SUBNET -> HOST (pivot gateway)
	RelExposes           RelationType = "EXPOSES"             // HOST -> SERVICE
	RelServesVHost       RelationType = "SERVES_VHOST"        // SERVICE -> VHOST
	RelHasEndpoint       RelationType = "HAS_ENDPOINT"        // SERVICE -> ENDPOINT
	RelHasFinding        RelationType = "HAS_FINDING"         // HOST|SERVICE|ENDPOINT|VHOST|IDENTITY -> FINDING
	RelBelongsTo         RelationType = "BELONGS_TO"          // SECRET -> IDENTITY
	RelAuthenticatesTo   RelationType = "AUTHENTICATES_TO"    // SECRET|CREDENTIAL -> SERVICE|HOST (valid login)
	RelAuthFailedOn      RelationType = "AUTH_FAILED_ON"      // SECRET|CREDENTIAL -> SERVICE|HOST (failed login)
	RelHasAccess         RelationType = "HAS_ACCESS"          // IDENTITY -> HOST (active shell/access)
	RelCanAccessResource RelationType = "CAN_ACCESS_RESOURCE" // IDENTITY -> ENDPOINT|ARTIFACT (share/db ACLs)
	RelLeakedFrom        RelationType = "LEAKED_FROM"         // SECRET|CREDENTIAL -> ARTIFACT|ENDPOINT|FINDING
	RelHasArtifact       RelationType = "HAS_ARTIFACT"        // HOST|SERVICE|ENDPOINT -> ARTIFACT
	RelDerivedFrom       RelationType = "DERIVED_FROM"        // FINDING -> ARTIFACT (Tier 3 promotion)
)

// EdgeStatus represents the verification state of an edge or finding (State Precedence Lattice).
type EdgeStatus string

const (
	StatusDiscovered    EdgeStatus = "DISCOVERED"
	StatusInProgress    EdgeStatus = "IN_PROGRESS"
	StatusVerified      EdgeStatus = "VERIFIED"
	StatusFalsePositive EdgeStatus = "FALSE_POSITIVE"
	StatusOutOfScope    EdgeStatus = "OUT_OF_SCOPE"
)

// StatusRank returns the numeric precedence tier (State Precedence Lattice).
// Rank 1 < Rank 2 < Rank 3.
func StatusRank(status EdgeStatus) int {
	switch status {
	case StatusDiscovered:
		return 1
	case StatusInProgress:
		return 2
	case StatusVerified, StatusFalsePositive, StatusOutOfScope:
		return 3
	default:
		return 0
	}
}

// IsValidStatus reports whether the status value belongs to the valid Lattice states.
func IsValidStatus(status EdgeStatus) bool {
	return StatusRank(status) > 0
}

// ResolveStateTransition enforces the non-downgrade rule:
// Automated parsers (isManual=false) may never overwrite a state of equal
// or higher rank (e.g. VERIFIED or FALSE_POSITIVE).
func ResolveStateTransition(current EdgeStatus, incoming EdgeStatus, isManual bool) EdgeStatus {
	if !IsValidStatus(incoming) {
		if IsValidStatus(current) {
			return current
		}
		return StatusDiscovered
	}
	if !IsValidStatus(current) {
		return incoming
	}
	if isManual {
		return incoming
	}
	if StatusRank(incoming) > StatusRank(current) {
		return incoming
	}
	return current
}

// AliasType classifies the identifiers/aliases associated with a HOST or SECRET node.
type AliasType string

const (
	AliasIP         AliasType = "ip"
	AliasMAC        AliasType = "mac"
	AliasSSHHostKey AliasType = "ssh_hostkey"
	AliasSMBGUID    AliasType = "smb_guid"
	AliasSecretHash AliasType = "secret_hash" // Enables O(1) SECRET lookup from hashcat.potfile
	AliasCustom     AliasType = "custom"
)

// IsStrongIdentityAlias returns true only for machine identity keys
// strong enough to justify an automatic Union-Find merge of two HOST nodes.
func IsStrongIdentityAlias(t AliasType) bool {
	switch t {
	case AliasMAC, AliasSSHHostKey, AliasSMBGUID:
		return true
	default:
		return false
	}
}

// AliasInput describes an alias or strong identifier attributed to a node.
type AliasInput struct {
	Type  AliasType
	Value string
}

// SourceMeta holds provenance metadata for the current ingestion batch.
type SourceMeta struct {
	ToolName    string
	FilePath    string
	CommandLine string
	ObservedAt  time.Time
	IsManual    bool
	Notes       string
}

// NodeInput is the intermediate representation (IR) of a node emitted by a parser.
type NodeInput struct {
	Type         NodeType
	CanonicalKey string
	Label        string
	Properties   map[string]any
	Aliases      []AliasInput
}

// EdgeInput is the intermediate representation (IR) of an edge emitted by a parser.
// It references nodes exclusively by their CanonicalKey (zero dependency on DB IDs).
type EdgeInput struct {
	SourceKey  string
	TargetKey  string
	Relation   RelationType
	Status     EdgeStatus
	Confidence int
	Properties map[string]any
}

// GraphMutation represents the pure output of a parser prior to SQLite persistence.
type GraphMutation struct {
	Nodes []NodeInput
	Edges []EdgeInput
}
