package defender

import (
	"fmt"
	"sort"
	"strings"
)

// The Resource Graph queries the lane runs. Field names are the ones the
// read-only spike found (design: "Spike findings"). Each query projects only
// what paths.go reads.

// PathsQuery returns every attack path the app can see.
const PathsQuery = `securityresources
| where type == "microsoft.security/attackpaths"
| project id, name, subscriptionId, properties`

// PricingsQuery returns each subscription's Defender CSPM tier. Attack paths
// need CloudPosture on Standard.
const PricingsQuery = `securityresources
| where type == "microsoft.security/pricings" and name == "CloudPosture"
| project subscriptionId, tier = tostring(properties.pricingTier)`

// ContainersQuery returns the subscriptions and resource groups, for names
// and the resource group's tags.
const ContainersQuery = `resourcecontainers
| where type in~ ("microsoft.resources/subscriptions", "microsoft.resources/subscriptions/resourcegroups")
| project type, name, resourceGroup, subscriptionId, tags`

// maxVMsPerQuery bounds the IN list: the query text has a size limit, and a
// lane with more than this many VMs on attack paths splits the query.
const maxVMsPerQuery = 200

// vmList is a KQL dynamic array of the VM IDs. Each one is checked against
// ValidVMID first: the IDs come from Azure, and the shape is what keeps one
// from ending the string and changing the query.
func vmList(ids []string) (string, error) {
	quoted := make([]string, 0, len(ids))
	for _, id := range ids {
		if !ValidVMID(id) {
			return "", fmt.Errorf("refusing to query an ID that is not a VM resource ID")
		}
		quoted = append(quoted, `"`+id+`"`)
	}
	return "dynamic([" + strings.Join(quoted, ",") + "])", nil
}

// AssessmentsQueries are the queries for the software-update and EDR
// assessments on the given VMs, one per batch of maxVMsPerQuery. Healthy
// software-update rows are left out: only what is still vulnerable.
func AssessmentsQueries(vmIDs []string) ([]string, error) {
	return batched(vmIDs, func(list string) string {
		return `securityresources
| where type == "microsoft.security/assessments"
| extend rid = tolower(tostring(properties.resourceDetails.ResourceId))
| where rid in (` + list + `)
| where (tostring(properties.metadata.recommendationCategory) =~ "SoftwareUpdate" and tostring(properties.status.code) =~ "Unhealthy")
     or isnotempty(properties.additionalData.EdrsFound)
| project id, properties`
	})
}

// VMsQueries are the queries for the VMs' OS, size, power state and tags.
func VMsQueries(vmIDs []string) ([]string, error) {
	return batched(vmIDs, func(list string) string {
		return `resources
| where type =~ "microsoft.compute/virtualmachines"
| where tolower(id) in (` + list + `)
| project id, name, resourceGroup, subscriptionId, location, tags,
    vmSize = tostring(properties.hardwareProfile.vmSize),
    powerState = tostring(properties.extended.instanceView.powerState.code),
    osName = tostring(properties.extended.instanceView.osName),
    osVersion = tostring(properties.extended.instanceView.osVersion),
    osType = tostring(properties.storageProfile.osDisk.osType)`
	})
}

func batched(vmIDs []string, q func(string) string) ([]string, error) {
	ids := uniqueSorted(vmIDs)
	var out []string
	for start := 0; start < len(ids); start += maxVMsPerQuery {
		end := start + maxVMsPerQuery
		if end > len(ids) {
			end = len(ids)
		}
		list, err := vmList(ids[start:end])
		if err != nil {
			return nil, err
		}
		out = append(out, q(list))
	}
	return out, nil
}

func uniqueSorted(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
