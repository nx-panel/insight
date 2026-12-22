package hints

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"gorm.io/gorm"

	"github.com/nx-panel/insight/internal/model"
)

// Ordering is the admin's say over the order Insight pushes. Off keeps the
// panel's own order, as if Insight were not installed: the reports, the
// alerts and Mode B go on. LeaveNodes (by id) and LeaveInbounds (by tag)
// are left out of the ranks: the panel puts what is not ranked after what
// is, in its own order — an inbound left out of a node that is still
// ranked, after that node's ranked inbounds.
type Ordering struct {
	Off           bool     `json:"off"`
	LeaveNodes    []uint   `json:"leaveNodes"`
	LeaveInbounds []string `json:"leaveInbounds"`
}

const (
	orderingKey = "ordering"
	// maxLeave bounds each list: far more than a fleet has.
	maxLeave = 500
)

// LoadOrdering is the saved ordering; never saved, ordering is on and
// nothing is left out.
func LoadOrdering(ctx context.Context, gdb *gorm.DB) (Ordering, error) {
	o := Ordering{LeaveNodes: []uint{}, LeaveInbounds: []string{}}
	var st model.State
	if err := gdb.WithContext(ctx).Where("key = ?", orderingKey).Limit(1).Find(&st).Error; err != nil {
		return o, err
	}
	if st.Value == "" {
		return o, nil
	}
	if err := json.Unmarshal([]byte(st.Value), &o); err != nil {
		return Ordering{LeaveNodes: []uint{}, LeaveInbounds: []string{}}, nil // a damaged row: on, nothing left out
	}
	return o.clean(), nil
}

// SaveOrdering keeps o, its lists cleaned: no zero node, no empty tag,
// each once, sorted, at most maxLeave each.
func SaveOrdering(ctx context.Context, gdb *gorm.DB, o Ordering) (Ordering, error) {
	o = o.clean()
	raw, err := json.Marshal(o)
	if err != nil {
		return o, err
	}
	return o, gdb.WithContext(ctx).Save(&model.State{Key: orderingKey, Value: string(raw)}).Error
}

func (o Ordering) clean() Ordering {
	nodes := []uint{}
	for _, id := range o.LeaveNodes {
		if id != 0 && !slices.Contains(nodes, id) {
			nodes = append(nodes, id)
		}
	}
	tags := []string{}
	for _, t := range o.LeaveInbounds {
		if t = strings.TrimSpace(t); t != "" && !slices.Contains(tags, t) {
			tags = append(tags, t)
		}
	}
	slices.Sort(nodes)
	slices.Sort(tags)
	if len(nodes) > maxLeave {
		nodes = nodes[:maxLeave]
	}
	if len(tags) > maxLeave {
		tags = tags[:maxLeave]
	}
	return Ordering{Off: o.Off, LeaveNodes: nodes, LeaveInbounds: tags}
}

// leaves is the lists as sets.
func (o Ordering) leaves() (map[uint]bool, map[string]bool) {
	nodes, tags := map[uint]bool{}, map[string]bool{}
	for _, id := range o.LeaveNodes {
		nodes[id] = true
	}
	for _, t := range o.LeaveInbounds {
		tags[t] = true
	}
	return nodes, tags
}

// leftKey names the two lists, "" for both empty.
func (o Ordering) leftKey() string {
	if len(o.LeaveNodes) == 0 && len(o.LeaveInbounds) == 0 {
		return ""
	}
	raw, _ := json.Marshal([]any{o.LeaveNodes, o.LeaveInbounds})
	return string(raw)
}

// leaveOut takes the left-out nodes and inbounds out of a group's order, a
// node with every inbound left out included.
func leaveOut(g Group, nodes map[uint]bool, tags map[string]bool) Group {
	if len(nodes) == 0 && len(tags) == 0 {
		return g
	}
	out := Group{ASN: g.ASN, CIDRs: g.CIDRs, Order: Order{Nodes: []uint{}, Inbounds: map[string][]string{}}}
	for _, id := range g.Order.Nodes {
		if nodes[id] {
			continue
		}
		key := strconv.FormatUint(uint64(id), 10)
		kept := []string{}
		for _, t := range g.Order.Inbounds[key] {
			if !tags[t] {
				kept = append(kept, t)
			}
		}
		if len(kept) == 0 {
			continue
		}
		out.Order.Nodes = append(out.Order.Nodes, id)
		out.Order.Inbounds[key] = kept
	}
	return out
}
