package reach

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/domain"
)

const maxPort = 65535

var protocols = []string{"TCP", "UDP", "SCTP"}

type portRange struct{ low, high int32 }

// portSet is a set of destination ports per protocol.
type portSet map[string][]portRange

func allPorts() portSet {
	result := portSet{}
	for _, protocol := range protocols {
		result[protocol] = []portRange{{1, maxPort}}
	}
	return result
}

// resolvePorts converts policy ports to numbers. A named port resolves against
// the destination's containers, so it can match nothing.
func resolvePorts(ports []domain.NetworkPolicyPort, destination []domain.ContainerPort) portSet {
	if len(ports) == 0 {
		return allPorts()
	}
	result := portSet{}
	for _, port := range ports {
		protocol := port.Protocol
		if protocol == "" {
			protocol = "TCP"
		}
		if port.Port == "" {
			result[protocol] = append(result[protocol], portRange{1, maxPort})
			continue
		}
		if number, err := strconv.ParseInt(port.Port, 10, 32); err == nil {
			high := int32(number)
			if port.EndPort != nil && *port.EndPort >= high {
				high = *port.EndPort
			}
			result[protocol] = append(result[protocol], portRange{int32(number), high})
			continue
		}
		for _, candidate := range destination {
			if candidate.Name == port.Port && candidate.Protocol == protocol {
				result[protocol] = append(result[protocol], portRange{candidate.Port, candidate.Port})
			}
		}
	}
	return result.normalize()
}

func (set portSet) normalize() portSet {
	result := portSet{}
	for protocol, ranges := range set {
		sorted := append([]portRange(nil), ranges...)
		sort.Slice(sorted, func(left, right int) bool { return sorted[left].low < sorted[right].low })
		var merged []portRange
		for _, item := range sorted {
			if len(merged) > 0 && item.low <= merged[len(merged)-1].high+1 {
				if item.high > merged[len(merged)-1].high {
					merged[len(merged)-1].high = item.high
				}
				continue
			}
			merged = append(merged, item)
		}
		if len(merged) > 0 {
			result[protocol] = merged
		}
	}
	return result
}

func (set portSet) union(other portSet) portSet {
	result := portSet{}
	for _, source := range []portSet{set, other} {
		for protocol, ranges := range source {
			result[protocol] = append(result[protocol], ranges...)
		}
	}
	return result.normalize()
}

func (set portSet) intersect(other portSet) portSet {
	result := portSet{}
	for protocol, ranges := range set {
		for _, left := range ranges {
			for _, right := range other[protocol] {
				low, high := max(left.low, right.low), min(left.high, right.high)
				if low <= high {
					result[protocol] = append(result[protocol], portRange{low, high})
				}
			}
		}
	}
	return result.normalize()
}

func (set portSet) empty() bool { return len(set) == 0 }

func (set portSet) String() string {
	if set.empty() {
		return "none"
	}
	full := 0
	var parts []string
	for _, protocol := range protocols {
		for _, item := range set[protocol] {
			switch {
			case item.low == 1 && item.high == maxPort:
				full++
				parts = append(parts, protocol+"/all")
			case item.low == item.high:
				parts = append(parts, fmt.Sprintf("%s/%d", protocol, item.low))
			default:
				parts = append(parts, fmt.Sprintf("%s/%d-%d", protocol, item.low, item.high))
			}
		}
	}
	if full == len(protocols) {
		return "all ports"
	}
	return strings.Join(parts, ", ")
}
