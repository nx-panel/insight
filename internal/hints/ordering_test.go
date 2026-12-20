package hints

import (
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/nx-panel/insight/internal/config"
	"github.com/nx-panel/insight/internal/db"
)

// TestTheOrderingSwitchAndWhatIsLeftOut: off, one empty document gives the
// panel its own order back and nothing more is pushed until ordering is on
// again; a node or inbound left out is not ranked, and the rest keep their
// order; with one node left there is nothing to order.
func TestTheOrderingSwitchAndWhatIsLeftOut(t *testing.T) {
	gdb, err := db.Open(config.Config{Driver: config.DriverSQLite, DSN: filepath.Join(t.TempDir(), "i.db")})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 21, 12, 30, 0, 0, time.UTC)
	hour := now.Truncate(time.Hour).Unix()
	seed(t, gdb, hour, 1, "trojan", 44244, 100, 20)
	seed(t, gdb, hour, 2, "vless", 44244, 100, 95)
	seed(t, gdb, hour, 2, "trojan", 44244, 100, 60)
	seed(t, gdb, hour, 3, "hy2", 44244, 100, 80)
	fp := &fakePanel{}
	h := &Hints{
		DB: gdb, State: &fakeState{}, Now: func() time.Time { return now }, Panel: func() Putter { return fp },
		Prefixes: func(map[uint32]bool) map[uint32][]netip.Prefix {
			return map[uint32][]netip.Prefix{44244: {netip.MustParsePrefix("5.160.0.0/16")}}
		},
	}
	ctx := t.Context()
	if o, err := LoadOrdering(ctx, gdb); err != nil || o.Off || len(o.LeaveNodes) != 0 {
		t.Fatalf("never saved: %+v %v", o, err)
	}
	if err := h.Push(ctx); err != nil || len(fp.puts) != 1 || len(fp.puts[0].Groups) != 1 || len(fp.puts[0].Groups[0].Order.Nodes) != 3 {
		t.Fatalf("on: %+v %v", fp.puts, err)
	}

	// Left out: node 3, and the vless inbound wherever it is.
	if _, err := SaveOrdering(ctx, gdb, Ordering{LeaveNodes: []uint{3, 3, 0}, LeaveInbounds: []string{" vless ", ""}}); err != nil {
		t.Fatal(err)
	}
	o, _ := LoadOrdering(ctx, gdb)
	if len(o.LeaveNodes) != 1 || len(o.LeaveInbounds) != 1 || o.LeaveInbounds[0] != "vless" {
		t.Fatalf("cleaned %+v", o)
	}
	if err := h.Push(ctx); err != nil || len(fp.puts) != 2 {
		t.Fatalf("left out: %d %v", len(fp.puts), err)
	}
	g := fp.puts[1].Groups[0]
	if len(g.Order.Nodes) != 2 || g.Order.Nodes[0] != 2 || g.Order.Nodes[1] != 1 ||
		len(g.Order.Inbounds["2"]) != 1 || g.Order.Inbounds["2"][0] != "trojan" || g.Order.Inbounds["3"] != nil {
		t.Fatalf("the group with node 3 and vless left out: %+v", g)
	}

	// Off: one empty document, then nothing.
	if _, err := SaveOrdering(ctx, gdb, Ordering{Off: true}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := h.Push(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if len(fp.puts) != 3 || len(fp.puts[2].Groups) != 0 || fp.puts[2].ExpiresAt != now.Add(time.Hour).Unix() {
		t.Fatalf("off: %d puts, last %+v", len(fp.puts), fp.puts[len(fp.puts)-1])
	}
	// On again: the order is pushed anew.
	if _, err := SaveOrdering(ctx, gdb, Ordering{}); err != nil {
		t.Fatal(err)
	}
	if err := h.Push(ctx); err != nil || len(fp.puts) != 4 || len(fp.puts[3].Groups) != 1 {
		t.Fatalf("on again: %d %v", len(fp.puts), err)
	}

	// Leaving out all but one node: nothing to order for the network.
	if _, err := SaveOrdering(ctx, gdb, Ordering{LeaveNodes: []uint{1, 3}}); err != nil {
		t.Fatal(err)
	}
	doc, err := h.Compute(ctx)
	if err != nil || len(doc.Groups) != 0 {
		t.Fatalf("one node left: %+v %v", doc.Groups, err)
	}
}
