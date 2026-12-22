package hints

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"sync"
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
	// The document the panel holds still ranks them, so it is taken back,
	// once.
	for range 2 {
		if err := h.Push(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if len(fp.puts) != 5 || len(fp.puts[4].Groups) != 0 {
		t.Fatalf("one node left: %d puts, last %+v", len(fp.puts), fp.puts[len(fp.puts)-1])
	}
}

// slowPanel holds its first PUT until release is closed.
type slowPanel struct {
	mu      sync.Mutex
	got     []Document
	started chan struct{}
	release chan struct{}
	first   sync.Once
}

func (p *slowPanel) Put(_ context.Context, _ string, body, _ any) error {
	p.first.Do(func() {
		close(p.started)
		<-p.release
	})
	p.mu.Lock()
	defer p.mu.Unlock()
	p.got = append(p.got, body.(Document))
	return nil
}

// TestOffWhileAPushIsUnderWay: the flush's ranked document is still on its
// way when ordering is turned off; the empty one reaches the panel last.
func TestOffWhileAPushIsUnderWay(t *testing.T) {
	gdb, err := db.Open(config.Config{Driver: config.DriverSQLite, DSN: filepath.Join(t.TempDir(), "i.db")})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 21, 12, 30, 0, 0, time.UTC)
	hour := now.Truncate(time.Hour).Unix()
	seed(t, gdb, hour, 1, "trojan", 44244, 100, 20)
	seed(t, gdb, hour, 2, "trojan", 44244, 100, 95)
	sp := &slowPanel{started: make(chan struct{}), release: make(chan struct{})}
	h := &Hints{
		DB: gdb, State: &fakeState{}, Now: func() time.Time { return now }, Panel: func() Putter { return sp },
		Prefixes: func(map[uint32]bool) map[uint32][]netip.Prefix {
			return map[uint32][]netip.Prefix{44244: {netip.MustParsePrefix("5.160.0.0/16")}}
		},
	}
	ctx := t.Context()
	errs := make(chan error, 2)
	go func() { errs <- h.Push(ctx) }()
	<-sp.started
	if _, err := SaveOrdering(ctx, gdb, Ordering{Off: true}); err != nil {
		t.Fatal(err)
	}
	go func() { errs <- h.Push(ctx) }()
	time.Sleep(50 * time.Millisecond) // time for the second push to overtake, were it able to
	close(sp.release)
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if len(sp.got) != 2 || len(sp.got[0].Groups) != 1 || len(sp.got[1].Groups) != 0 {
		t.Fatalf("the panel got %+v", sp.got)
	}
}

// TestLeaveOutOfAKeptGroup: in an outage the group kept from before loses a
// node whose inbounds are all left out, as it would be without one.
func TestLeaveOutOfAKeptGroup(t *testing.T) {
	g := leaveOut(Group{ASN: 1, Order: Order{Nodes: []uint{3, 2, 1}, Inbounds: map[string][]string{
		"1": {"trojan"}, "2": {"vless", "trojan"}, "3": {"hy2"},
	}}}, map[uint]bool{}, map[string]bool{"hy2": true, "vless": true})
	if len(g.Order.Nodes) != 2 || g.Order.Nodes[0] != 2 || g.Order.Nodes[1] != 1 || len(g.Order.Inbounds) != 2 || g.Order.Inbounds["2"][0] != "trojan" {
		t.Fatalf("kept %+v", g.Order)
	}
}

// lossyPanel takes every document and loses the answers it is told to.
type lossyPanel struct {
	fakePanel
	lose bool
}

func (p *lossyPanel) Put(ctx context.Context, path string, body, out any) error {
	_ = p.fakePanel.Put(ctx, path, body, out)
	if p.lose {
		return errors.New("no answer")
	}
	return nil
}

// TestWhatThePanelHoldsAcrossARestartAndALostAnswer: a saved left-out list
// found at the start is no change, so nothing to order leaves the panel its
// document; one changed after the start, the first push of the run
// included, takes it back; and so does turning ordering off after a ranked
// document whose answer was lost.
func TestWhatThePanelHoldsAcrossARestartAndALostAnswer(t *testing.T) {
	gdb, err := db.Open(config.Config{Driver: config.DriverSQLite, DSN: filepath.Join(t.TempDir(), "i.db")})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 21, 12, 30, 0, 0, time.UTC)
	for id := uint(1); id <= 3; id++ {
		seed(t, gdb, now.Truncate(time.Hour).Unix(), id, "trojan", 44244, 100, 20*uint64(id))
	}
	ctx := t.Context()
	save := func(o Ordering) {
		t.Helper()
		if _, err := SaveOrdering(ctx, gdb, o); err != nil {
			t.Fatal(err)
		}
	}
	fp := &lossyPanel{}
	var prefixes map[uint32][]netip.Prefix
	start := func() *Hints {
		return &Hints{
			DB: gdb, State: &fakeState{}, Now: func() time.Time { return now }, Panel: func() Putter { return fp },
			Prefixes: func(map[uint32]bool) map[uint32][]netip.Prefix { return prefixes },
		}
	}
	save(Ordering{LeaveNodes: []uint{3}})
	h := start() // the ranges are not read yet: nothing to order
	if err := h.Push(ctx); err != nil || len(fp.puts) != 0 {
		t.Fatalf("a restart took the panel's document back: %d puts %v", len(fp.puts), err)
	}
	// The settings page saves before the run's first push.
	h = start()
	if err := h.Look(ctx); err != nil {
		t.Fatal(err)
	}
	save(Ordering{LeaveNodes: []uint{2, 3}})
	if err := h.Push(ctx); err != nil || len(fp.puts) != 1 || len(fp.puts[0].Groups) != 0 {
		t.Fatalf("a change after the start: %+v %v", fp.puts, err)
	}
	// Ordered again, the answer lost, then off.
	prefixes = map[uint32][]netip.Prefix{44244: {netip.MustParsePrefix("5.160.0.0/16")}}
	save(Ordering{})
	fp.lose = true
	if err := h.Push(ctx); err == nil || len(fp.puts) != 2 {
		t.Fatalf("the lost answer: %d puts %v", len(fp.puts), err)
	}
	fp.lose = false
	save(Ordering{Off: true})
	if err := h.Push(ctx); err != nil || len(fp.puts) != 3 || len(fp.puts[2].Groups) != 0 {
		t.Fatalf("off after a lost answer: %d puts %v", len(fp.puts), err)
	}
}
