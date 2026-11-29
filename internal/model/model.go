package model

import "time"

// NodeType ορίζει τους επιτρεπτούς τύπους κόμβων στο γράφημα του SecMind (Ontology v2).
type NodeType string

const (
	NodeHost       NodeType = "HOST"
	NodeVHost      NodeType = "VHOST"
	NodeSubnet     NodeType = "SUBNET"
	NodeService    NodeType = "SERVICE"
	NodeEndpoint   NodeType = "ENDPOINT"
	NodeIdentity   NodeType = "IDENTITY"
	NodeSecret     NodeType = "SECRET"
	NodeCredential NodeType = "CREDENTIAL" // Διατηρείται για συμβατότητα (v0.1–v0.4)
	NodeFinding    NodeType = "FINDING"
	NodeArtifact   NodeType = "ARTIFACT"
)

// FindingCategory κατηγοριοποιεί τα ευρήματα χωρίς διάσπαση του κόμβου FINDING.
type FindingCategory string

const (
	CategoryVuln      FindingCategory = "VULN"
	CategoryPrivEsc   FindingCategory = "PRIVESC"
	CategoryADAbuse   FindingCategory = "AD_ABUSE"
	CategoryMisconfig FindingCategory = "MISCONFIG"
)

// RelationType ορίζει τους τύπους ακμών (σχέσεων) ανάμεσα στους κόμβους.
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

// EdgeStatus αναπαριστά την κατάσταση επαλήθευσης μιας ακμής ή ευρήματος (State Precedence Lattice).
type EdgeStatus string

const (
	StatusDiscovered    EdgeStatus = "DISCOVERED"
	StatusInProgress    EdgeStatus = "IN_PROGRESS"
	StatusVerified      EdgeStatus = "VERIFIED"
	StatusFalsePositive EdgeStatus = "FALSE_POSITIVE"
	StatusOutOfScope    EdgeStatus = "OUT_OF_SCOPE"
)

// StatusRank επιστρέφει την αριθμητική βαθμίδα προτεραιότητας (State Precedence Lattice).
// Βαθμίδα 1 < Βαθμίδα 2 < Βαθμίδα 3.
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

// IsValidStatus ελέγχει αν η τιμή κατάστασης ανήκει στις επιτρεπτές τιμές του Lattice.
func IsValidStatus(status EdgeStatus) bool {
	return StatusRank(status) > 0
}

// ResolveStateTransition εφαρμόζει τον κανόνα μη-υποβάθμισης:
// Αυτοματοποιημένοι parsers (isManual=false) δεν επιτρέπεται ποτέ να αλλοιώσουν
// κατάσταση ίσης ή ανώτερης βαθμίδας (π.χ. VERIFIED ή FALSE_POSITIVE).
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

// AliasType κατηγοριοποιεί τα αναγνωριστικά/ψευδώνυμα ενός κόμβου HOST ή SECRET.
type AliasType string

const (
	AliasIP         AliasType = "ip"
	AliasMAC        AliasType = "mac"
	AliasSSHHostKey AliasType = "ssh_hostkey"
	AliasSMBGUID    AliasType = "smb_guid"
	AliasSecretHash AliasType = "secret_hash" // Επιτρέπει O(1) εύρεση SECRET από hashcat.potfile!
	AliasCustom     AliasType = "custom"
)

// IsStrongIdentityAlias επιστρέφει true μόνο για κλειδιά ταυτότητας μηχανήματος
// που δικαιολογούν αυτόματο Union-Find merge δύο κόμβων HOST.
func IsStrongIdentityAlias(t AliasType) bool {
	switch t {
	case AliasMAC, AliasSSHHostKey, AliasSMBGUID:
		return true
	default:
		return false
	}
}

// AliasInput περιγράφει ένα ψευδώνυμο ή ισχυρό αναγνωριστικό που αποδίδεται σε κόμβο.
type AliasInput struct {
	Type  AliasType
	Value string
}

// SourceMeta περιέχει μεταδεδομένα προέλευσης για το τρέχον ingestion batch.
type SourceMeta struct {
	ToolName   string
	FilePath   string
	ObservedAt time.Time
	IsManual   bool
	Notes      string
}

// NodeInput είναι η ενδιάμεση αναπαράσταση (IR) ενός κόμβου που παράγει ένας parser.
type NodeInput struct {
	Type         NodeType
	CanonicalKey string
	Label        string
	Properties   map[string]any
	Aliases      []AliasInput
}

// EdgeInput είναι η ενδιάμεση αναπαράσταση (IR) μιας ακμής που παράγει ένας parser.
// Αναφέρεται στους κόμβους αποκλειστικά μέσω των CanonicalKey τους (μηδέν εξάρτηση από DB IDs).
type EdgeInput struct {
	SourceKey  string
	TargetKey  string
	Relation   RelationType
	Status     EdgeStatus
	Confidence int
	Properties map[string]any
}

// GraphMutation αποτελεί το καθαρό αποτέλεσμα ενός parser πριν την εγγραφή στη SQLite.
type GraphMutation struct {
	Nodes []NodeInput
	Edges []EdgeInput
}
