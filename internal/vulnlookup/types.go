package vulnlookup

import "context"

// DetectionSummary is the normalized vulnerability evidence returned by any backend.
type DetectionSummary struct {
	Source      string
	ExternalIDs []string
	HostCount   int
	MaxScore    int
	LastSeen    string
	Hosts       []string
}

// Result is the normalized response for a single CVE lookup.
type Result struct {
	CVE         string
	Status      string
	Source      string
	ExternalIDs []string
	// Titles is the provider's own name for the detections in ExternalIDs,
	// e.g. "Google Chrome Prior to 131.0 Multiple Vulnerabilities". The
	// digest names the product a finding is about from it when CISA KEV and
	// NVD cannot. Nil when the provider has none.
	Titles []string

	// HostCount is the number of distinct MACHINES affected: the union across
	// this CVE's detection IDs, not the sum of their host counts. A CVE
	// routinely maps to several QIDs for the same cumulative update, and
	// summing counted the same machine once per QID.
	HostCount int
	// HostCountIsFloor means the provider truncated its host lists, so the
	// union is a lower bound. Anything printing HostCount has to say "at
	// least" when this is set, or it is reporting a floor as a measurement.
	HostCountIsFloor bool
	// Detections is the number of open detections - roughly QID-by-host pairs.
	// Kept distinct from HostCount because "1234 detections" and "1234
	// machines" are wildly different facts and the old code produced one
	// number that was quietly used as both.
	Detections int

	MaxScore    int
	LastSeen    string
	SampleHosts []string
	Reason      string

	// Scope says which hosts the counts cover ("hosts tagged Cloud Agent in
	// Qualys"); empty is every host. A ticket keeps the scope it was counted
	// under, so a later change of scope is not reported as remediation.
	Scope string

	// Hosts is every affected machine, not a sample.
	//
	// Separate from SampleHosts, which exists for display and is capped at
	// ten. A remediation ticket needs the whole list - a ticket with no
	// hostnames to work on is useless - and the Qualys client already builds
	// this union internally; it simply was not carried across the interface.
	//
	// MAY BE SHORTER THAN HostCount. When the provider truncates its per-QID
	// host lists, HostCountIsFloor is set and HostCount can exceed len(Hosts).
	// Anything presenting these must take the COUNT from HostCount and the
	// NAMES from Hosts, and say the names are partial - deriving a count from
	// len(Hosts) silently understates the estate.
	//
	// Providers that cannot enumerate hosts leave this nil. That is not the
	// same as zero hosts; check Status.
	Hosts []string

	// DetectedIDs is the subset of ExternalIDs actually detected on at least
	// one host, sorted. ExternalIDs is every detection ID the provider maps to
	// the CVE - for Qualys, every QID in the KnowledgeBase that mentions it:
	// every Linux distribution, appliance and old Windows build, 250 of them
	// for one kernel CVE on one host (CR-26369). A remediation ticket names
	// the ones on our machines, which is what IT has to fix.
	//
	// Nil when the provider cannot say which IDs are on hosts; callers then
	// fall back to ExternalIDs.
	DetectedIDs []string
	// HostIDs maps each name in Hosts to the detection IDs found on it,
	// sorted. Nil when the provider cannot say. Built from the same per-ID
	// host lists as Hosts, so it is partial exactly when Hosts is.
	HostIDs map[string][]string
	// Evidence maps a name in Hosts, then a detection ID, to what the
	// scanner saw there: "Missing Patch/KB: KB5143583 ... Installed Version:
	// 10.0.19041.5737", or a file path and version. Cleaned and bounded. Nil
	// unless the provider was asked for it (Qualys: EnableEvidence).
	Evidence map[string]map[string]string
	// Fixes is the provider's own fix record for each ID in DetectedIDs,
	// filled by the caller from a FixFetcher. Nil when none was fetched.
	Fixes map[string]Fix
}

// Fix is how the provider says to fix one detection: for Qualys, the
// KnowledgeBase record of a QID. Plain text, already bounded.
type Fix struct {
	ID    string
	Title string
	// Solution is the provider's fix text, converted from HTML.
	Solution string
	// Patchable is "1" when the vendor has a patch, "0" when not, "" when
	// the provider does not say.
	Patchable string
	// VendorRefs are the vendor's identifiers with their links: KB5143583,
	// VMSA-2023-0013, the Oracle alert. The link is the fix document. URL is
	// empty unless it is http(s).
	VendorRefs []VendorRef
	// Software is "vendor/product", lower case: what the fix is to.
	Software []string
}

// VendorRef is one vendor identifier and its link.
type VendorRef struct {
	ID  string
	URL string
}

// FixFetcher is a provider that can say how to fix its detections. Optional:
// a provider without it files tickets without fix steps.
type FixFetcher interface {
	Fixes(ctx context.Context, ids []string) (map[string]Fix, error)
}

// LookupProvider defines the swappable VM/EDR/backend boundary.
// Implementations can use Qualys QIDs, CrowdStrike IDs, Defender IDs, etc.,
// but callers only ask whether a CVE is present and receive normalized evidence.
type LookupProvider interface {
	Name() string
	LookupCVE(ctx context.Context, cve string) (Result, error)
}

const (
	StatusPresent    = "PRESENT"
	StatusNotPresent = "NOT_PRESENT"
	StatusUnknown    = "UNKNOWN"
)
