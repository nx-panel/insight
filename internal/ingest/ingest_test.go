package ingest

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nx-panel/addon-kit/panel"
	"gorm.io/gorm"

	"github.com/nx-panel/insight/internal/config"
	"github.com/nx-panel/insight/internal/db"
	"github.com/nx-panel/insight/internal/model"
	"github.com/nx-panel/insight/internal/netinfo"
)

func openDB(t *testing.T) *gorm.DB {
	t.Helper()
	dir := t.TempDir()
	gdb, err := db.Open(config.Config{Driver: config.DriverSQLite, DSN: filepath.Join(dir, "insight.db")})
	if err != nil {
		t.Fatal(err)
	}
	return gdb
}

func netDB(t *testing.T) *netinfo.DB {
	t.Helper()
	var asn strings.Builder
	asn.WriteString("5.160.0.0\t5.160.255.255\t44244\tIR\tIRANCELL-AS\n")
	asn.WriteString("2.176.0.0\t2.191.255.255\t58224\tIR\tTCI\n")
	asn.WriteString("88.198.0.0\t88.198.255.255\t24940\tDE\tHETZNER-AS\n")
	// 40 more one-/24 ASNs, for the top-K folding.
	for i := range 40 {
		fmt.Fprintf(&asn, "100.%d.0.0\t100.%d.0.255\t%d\tRU\tAS-%d\n", i, i, 64600+i, i)
	}
	a, err := netinfo.ReadASN(strings.NewReader(asn.String()))
	if err != nil {
		t.Fatal(err)
	}
	c, err := netinfo.ReadCity(strings.NewReader("5.160.0.0,5.160.255.255,AS,IR,Isfahan,Isfahan,0,0\n"), []string{"IR"})
	if err != nil {
		t.Fatal(err)
	}
	d := &netinfo.DB{}
	d.SetASN(a)
	d.SetCity(c)
	return d
}

// fakePanel answers the two calls Insight makes, and records the cursors
// it was asked from.
type fakePanel struct {
	mu      sync.Mutex
	samples []Sample
	tunnels []TunnelSample
	shapes  []NodeState
	nodes   []panelNode
	asked   []string
	status  int
}

func (f *fakePanel) Get(_ context.Context, path string, out any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, path)
	if f.status != 0 {
		return &panel.Error{Status: f.status, Message: "no"}
	}
	var body any
	switch {
	case strings.HasPrefix(path, "/telemetry/paths"):
		var since uint64
		fmt.Sscanf(path[strings.Index(path, "since=")+6:], "%d", &since)
		p := page{Active: true, Samples: []Sample{}, Cursor: since, Nodes: f.shapes}
		for _, s := range f.samples {
			if s.Cursor > since {
				p.Samples = append(p.Samples, s)
				p.Cursor = s.Cursor
			}
		}
		for _, s := range f.tunnels {
			if s.Cursor > since {
				p.Tunnels = append(p.Tunnels, s)
				p.Cursor = max(p.Cursor, s.Cursor)
			}
		}
		body = p
	case strings.HasPrefix(path, "/nodes"):
		body = map[string]any{"items": f.nodes}
	default:
		return &panel.Error{Status: http.StatusNotFound}
	}
	raw, _ := json.Marshal(body)
	return json.Unmarshal(raw, out)
}

func (f *fakePanel) add(s Sample) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s.Cursor = uint64(len(f.samples) + 1)
	f.samples = append(f.samples, s)
}

var hour = time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC).Unix()

// atHour is the ingest's clock in these tests: within the hour the samples
// are stamped in, so none reads as a node with a wrong clock.
func atHour() time.Time { return time.Unix(hour+3500, 0) }

// TestASampleBecomesAnHourlyRowWithoutItsPrefix: a
// polled sample is an hourly row with the client's ASN and region, the
// prefix nowhere in the database, and the cursor kept with it so the next
// poll asks only for what is new.
func TestASampleBecomesAnHourlyRowWithoutItsPrefix(t *testing.T) {
	gdb := openDB(t)
	fp := &fakePanel{}
	in := &Ingest{Now: atHour, DB: gdb, Net: netDB(t), Panel: func() Getter { return fp }}
	fp.add(Sample{
		NodeID: 3, DateTime: hour + 125, Inbound: "vless-reality", Network: "tcp", Prefix: "5.160.7.0/24",
		SourceKind: "peer", Accepted: 10, Authed: 7, Failed: map[string]uint32{"auth": 2, "timeout": 1}, EarlyClose: 1,
		DurP50: 60, RTTP50: 150, RetransPPM: 20000, Up: 1000, Down: 9000,
	})
	fp.add(Sample{
		NodeID: 3, DateTime: hour + 1800, Inbound: "vless-reality", Network: "tcp", Prefix: "5.160.9.0/24",
		SourceKind: "peer", Accepted: 5, Authed: 3, RTTP50: 250,
		Replayed: 2, FollowUpFail: 1, Failed: map[string]uint32{"quic_initial_bad": 4},
	})
	if err := in.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := in.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	var rows []model.PathHour
	if err := gdb.Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows = %+v, want the two /24s of one ASN in one hour folded into one cell", rows)
	}
	r := rows[0]
	if r.Hour != hour || r.NodeID != 3 || r.ClientASN != 44244 || r.Country != "IR" || r.Region != "Isfahan" ||
		r.Accepted != 15 || r.Authed != 10 || r.FailedAuth != 2 || r.FailedTimeout != 1 || r.EarlyClose != 1 ||
		r.RTTSum != 150*7+250*3 || r.RTTN != 10 || r.Up != 1000 || r.Down != 9000 ||
		r.Replayed != 2 || r.FollowUpFail != 1 || r.FailedQUIC != 4 || r.FailedOther != 0 {
		t.Fatalf("row = %+v", r)
	}
	assertNoPrefix(t, gdb)

	fp.add(Sample{NodeID: 3, DateTime: hour + 3000, Inbound: "vless-reality", Network: "tcp", Prefix: "5.160.7.0/24", SourceKind: "peer", Accepted: 1})
	fresh := &Ingest{Now: atHour, DB: gdb, Net: in.Net, Panel: in.Panel} // a restart
	if err := fresh.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if last := fp.asked[len(fp.asked)-1]; !strings.Contains(last, "since=2&") {
		t.Fatalf("after a restart the poll asked %q, want since=2", last)
	}
	if err := fresh.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	var again model.PathHour
	gdb.First(&again, r.ID)
	if again.Accepted != 16 || again.Replayed != 2 {
		t.Fatalf("the next flush did not add into the cell: %d", again.Accepted)
	}
}

// TestALocalClientIsShownAndNotJudged: a prefix no network routes (a
// client on the node's own network) is not looked up: it becomes a cell of
// model.LocalCountry, by the kind of range, with OtherASN, so the detector
// never observes it.
func TestALocalClientIsShownAndNotJudged(t *testing.T) {
	gdb := openDB(t)
	fp := &fakePanel{}
	var observed []uint32
	in := &Ingest{
		Now: atHour, DB: gdb, Net: netDB(t), Panel: func() Getter { return fp },
		Observe: func(_ uint, _ string, asn uint32, _ string, _ model.PathCounters) { observed = append(observed, asn) },
	}
	for _, p := range []string{"192.168.20.0/24", "10.9.0.0/24", "100.64.1.0/24", "fd00:1::/48", "127.0.0.0/24", "fe80::/48"} {
		fp.add(Sample{NodeID: 2, DateTime: hour, Inbound: "ovpn", Network: "tcp", Prefix: p, SourceKind: "peer", Accepted: 10, Failed: map[string]uint32{"auth": 10}})
	}
	fp.add(Sample{NodeID: 2, DateTime: hour, Inbound: "ovpn", Network: "tcp", Prefix: "5.160.7.0/24", SourceKind: "peer", Accepted: 1, Authed: 1})
	if err := in.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := in.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	var rows []model.PathHour
	if err := gdb.Where("country = ?", model.LocalCountry).Order("region").Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	got := map[string]uint64{}
	for _, r := range rows {
		if r.ClientASN != OtherASN || r.NodeID != 2 || r.Inbound != "ovpn" {
			t.Fatalf("local row = %+v", r)
		}
		got[r.Region] = r.Accepted
	}
	if len(got) != 4 || got["private"] != 30 || got["cgnat"] != 10 || got["loopback"] != 10 || got["link-local"] != 10 {
		t.Fatalf("local cells by kind = %v", got)
	}
	var routed model.PathHour
	if err := gdb.Where("client_asn = ?", 44244).First(&routed).Error; err != nil || routed.Country != "IR" {
		t.Fatalf("the routed client = %+v, %v", routed, err)
	}
	if !slices.Equal(observed, []uint32{0, 0, 0, 0, 0, 0, 44244}) {
		t.Fatalf("observed = %v", observed)
	}
	assertNoPrefix(t, gdb)
}

// assertNoPrefix: no column of any table is a prefix or an address of a
// client, and no stored value looks like the prefixes polled.
func assertNoPrefix(t *testing.T, gdb *gorm.DB) {
	t.Helper()
	for _, m := range model.All() {
		cols, err := gdb.Migrator().ColumnTypes(m)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range cols {
			if n := c.Name(); strings.Contains(n, "prefix") || n == "client_ip" || n == "source" {
				t.Errorf("table %T has a column %q", m, n)
			}
		}
	}
	for _, table := range []string{"path_hours", "path_sig_hours", "tunnel_hours", "cloud_outbox"} {
		var dump []map[string]any
		gdb.Raw("SELECT * FROM " + table).Scan(&dump)
		for _, row := range dump {
			for k, v := range row {
				var s string
				switch x := v.(type) {
				case string:
					s = x
				case []byte:
					// The outbox body is a gzipped batch.
					if zr, err := gzip.NewReader(bytes.NewReader(x)); err == nil {
						raw, _ := io.ReadAll(zr)
						s = string(raw)
					} else {
						s = string(x)
					}
				default:
					continue
				}
				if strings.Contains(s, "5.160.") {
					t.Errorf("%s.%s holds %q", table, k, s)
				}
			}
		}
	}
}

// TestTopKFoldsTheRest: past TopK client ASNs on one node and inbound in an
// hour, the rest share the OtherASN cell, with no country or region; the
// busiest are the ones kept, also across flushes.
func TestTopKFoldsTheRest(t *testing.T) {
	gdb := openDB(t)
	fp := &fakePanel{}
	in := &Ingest{Now: atHour, DB: gdb, Net: netDB(t), Panel: func() Getter { return fp }}
	for i := range 35 {
		fp.add(Sample{NodeID: 1, DateTime: hour, Inbound: "in", Network: "tcp", Prefix: fmt.Sprintf("100.%d.0.0/24", i), SourceKind: "peer", Accepted: uint32(100 - i)})
	}
	if err := in.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := in.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	fp.add(Sample{NodeID: 1, DateTime: hour, Inbound: "in", Network: "tcp", Prefix: "100.39.0.0/24", SourceKind: "peer", Accepted: 1000})
	fresh := &Ingest{Now: atHour, DB: gdb, Net: in.Net, Panel: in.Panel}
	if err := fresh.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := fresh.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	var cells int64
	gdb.Model(&model.PathHour{}).Where("client_asn <> ?", OtherASN).Count(&cells)
	var other model.PathHour
	if err := gdb.Where("client_asn = ?", OtherASN).First(&other).Error; err != nil {
		t.Fatal(err)
	}
	// 30 kept (the busiest: 100 … 71), 5 folded (70 … 66), then a 36th ASN
	// arriving later folds too, however busy, because the hour is full.
	if cells != TopK || other.Accepted != 70+69+68+67+66+1000 || other.Country != "" {
		t.Fatalf("own cells %d, other %+v", cells, other)
	}
	var kept model.PathHour
	if err := gdb.Where("client_asn = ?", 64600).First(&kept).Error; err != nil || kept.Accepted != 100 {
		t.Fatalf("the busiest ASN is not kept: %+v %v", kept, err)
	}
}

// TestPollStates: a panel without the route and a token without the scope
// say so, instead of failing silently.
func TestPollStates(t *testing.T) {
	gdb := openDB(t)
	fp := &fakePanel{status: http.StatusNotFound}
	in := &Ingest{Now: atHour, DB: gdb, Net: netDB(t), Panel: func() Getter { return fp }}
	_ = in.Poll(t.Context())
	if s := in.Status(); s.State != StateUnsupported {
		t.Fatalf("404: %+v", s)
	}
	fp.status = http.StatusForbidden
	_ = in.Poll(t.Context())
	if s := in.Status(); s.State != StateNoScope {
		t.Fatalf("403: %+v", s)
	}
	fp.status = 0
	if err := in.Poll(t.Context()); err != nil || in.Status().State != StateOK {
		t.Fatalf("ok: %v %+v", err, in.Status())
	}
	unregistered := &Ingest{Now: atHour, DB: gdb, Panel: func() Getter { return nil }}
	if err := unregistered.Poll(t.Context()); err != nil || unregistered.Status().State != StateWaiting {
		t.Fatalf("unregistered: %v %+v", err, unregistered.Status())
	}
}

// TestReadyAfterTheFirstPollIsWorkedThrough: not before a poll reached the
// panel, not after one before its flush, and only once the flush and what
// follows it have run.
func TestReadyAfterTheFirstPollIsWorkedThrough(t *testing.T) {
	ctx := t.Context()
	fp := &fakePanel{status: http.StatusBadGateway}
	var readyInAfterFlush []bool
	in := &Ingest{Now: atHour, DB: openDB(t), Net: netDB(t), Panel: func() Getter { return fp }}
	in.AfterFlush = func(context.Context) { readyInAfterFlush = append(readyInAfterFlush, in.Ready()) }
	if in.Ready() {
		t.Fatal("ready before any poll")
	}
	_ = in.Poll(ctx) // the panel does not answer
	if err := in.flushRound(ctx); err != nil || in.Ready() {
		t.Fatalf("after a failed poll and a flush: err %v, ready %v", err, in.Ready())
	}
	fp.status = 0
	if err := in.Poll(ctx); err != nil || in.Ready() {
		t.Fatalf("after a poll, before its flush: err %v, ready %v", err, in.Ready())
	}
	if err := in.flushRound(ctx); err != nil || !in.Ready() {
		t.Fatalf("after the flush: err %v, ready %v", err, in.Ready())
	}
	if len(readyInAfterFlush) != 2 || readyInAfterFlush[1] {
		t.Fatalf("ready during AfterFlush: %v, want it only after", readyInAfterFlush)
	}
}

// TestNodeNetinfoAndOverrides: a node's host
// ASN and city are filled from its address, and an override stays over a
// later refresh.
func TestNodeNetinfoAndOverrides(t *testing.T) {
	gdb := openDB(t)
	cityFile := filepath.Join(t.TempDir(), "city.csv.gz")
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write([]byte("88.198.0.0,88.198.255.255,EU,DE,Saxony,Falkenstein,0,0\n"))
	w.Close()
	if err := os.WriteFile(cityFile, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	fp := &fakePanel{nodes: []panelNode{
		{ID: 1, Name: "fsn", Address: "10.0.0.1", LinkAddress: "Main|88.198.10.20,backup.example.com"},
		{ID: 2, Name: "named", Address: "node.example.com"},
	}}
	n := &Nodes{
		DB: gdb, Net: netDB(t), Panel: func() Getter { return fp }, CityFile: func() string { return cityFile },
		Resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
			if host == "node.example.com" {
				return []netip.Addr{netip.MustParseAddr("5.160.1.1")}, nil
			}
			return nil, fmt.Errorf("no %s", host)
		},
	}
	if err := n.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	var fsn, named model.NodeNetinfo
	gdb.First(&fsn, 1)
	gdb.First(&named, 2)
	if fsn.Address != "88.198.10.20" || fsn.ASN != 24940 || fsn.Org != "HETZNER-AS" || fsn.Country != "DE" || fsn.City != "Falkenstein" {
		t.Fatalf("fsn = %+v", fsn)
	}
	if named.ASN != 44244 {
		t.Fatalf("a node by name was not resolved: %+v", named)
	}
	if err := Override(gdb, 1, 0, "", "", "Nuremberg"); err != nil {
		t.Fatal(err)
	}
	if err := n.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	gdb.First(&fsn, 1)
	if _, _, _, city := fsn.Effective(); city != "Nuremberg" || fsn.City != "Falkenstein" {
		t.Fatalf("the override did not hold over a refresh: %+v", fsn)
	}
	fp.nodes = fp.nodes[:1]
	if err := n.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	var count int64
	gdb.Model(&model.NodeNetinfo{}).Count(&count)
	if count != 1 {
		t.Fatalf("a node removed on the panel stayed: %d rows", count)
	}
	if err := Override(gdb, 9, 1, "", "", ""); err == nil {
		t.Fatal("an override of an unknown node was taken")
	}
}

// TestCompactFoldsHoursIntoDays: hours past PathHourDays become one row per
// day and cell; days past PathDayDays go.
func TestCompactFoldsHoursIntoDays(t *testing.T) {
	gdb := openDB(t)
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	old := now.AddDate(0, 0, -10).Truncate(24 * time.Hour).Unix()
	cell := model.PathCell{NodeID: 1, Inbound: "in", ClientASN: 44244, Country: "IR", Network: "tcp", SourceKind: "peer"}
	for i := range 3 {
		row := model.PathHour{Hour: old + int64(i)*3600, PathCell: cell, PathCounters: model.PathCounters{Accepted: 10, RTTSum: 100, RTTN: 1}}
		if err := gdb.Create(&row).Error; err != nil {
			t.Fatal(err)
		}
	}
	recent := model.PathHour{Hour: now.Add(-time.Hour).Unix(), PathCell: cell, PathCounters: model.PathCounters{Accepted: 1}}
	ancient := model.PathDay{Day: now.AddDate(0, 0, -100).Truncate(24 * time.Hour).Unix(), PathCell: cell}
	gdb.Create(&recent)
	gdb.Create(&ancient)
	if err := Compact(t.Context(), gdb, now); err != nil {
		t.Fatal(err)
	}
	var hours []model.PathHour
	var days []model.PathDay
	gdb.Find(&hours)
	gdb.Find(&days)
	if len(hours) != 1 || hours[0].ID != recent.ID {
		t.Fatalf("hours = %+v", hours)
	}
	if len(days) != 1 || days[0].Day != old || days[0].Accepted != 30 || days[0].RTTN != 3 {
		t.Fatalf("days = %+v", days)
	}
}

// TestPostgres runs the flush, the top-K folding and the compaction on
// PostgreSQL when NX_INSIGHT_PG_DSN names one: the upsert's SQL is the one
// thing that differs between the two databases.
func TestPostgres(t *testing.T) {
	dsn := os.Getenv("NX_INSIGHT_PG_DSN")
	if dsn == "" {
		t.Skip("NX_INSIGHT_PG_DSN names no database")
	}
	gdb, err := db.Open(config.Config{Driver: config.DriverPostgres, DSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range model.All() {
		gdb.Session(&gorm.Session{AllowGlobalUpdate: true}).Delete(m)
	}
	fp := &fakePanel{}
	in := &Ingest{Now: atHour, DB: gdb, Net: netDB(t), Panel: func() Getter { return fp }}
	for i := range 2 {
		fp.add(Sample{NodeID: 1, DateTime: hour, Inbound: "in", Network: "tcp", Prefix: "5.160.1.0/24", SourceKind: "peer", Accepted: uint32(i + 1)})
		if err := in.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := in.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	var r model.PathHour
	if err := gdb.First(&r).Error; err != nil || r.Accepted != 3 {
		t.Fatalf("row %+v, %v", r, err)
	}
	if err := Compact(t.Context(), gdb, time.Unix(hour, 0).AddDate(0, 0, 9)); err != nil {
		t.Fatal(err)
	}
	var d model.PathDay
	if err := gdb.First(&d).Error; err != nil || d.Accepted != 3 {
		t.Fatalf("day %+v, %v", d, err)
	}
}

// TestACursorThePanelNeverGaveIsLetGo: a panel that restarted (or another
// panel, or a restored database) answers our cursor with gap and everything
// it holds, numbered from somewhere below it. Its cursor is taken — kept,
// ours would ask for and add all of that again on every poll.
func TestACursorThePanelNeverGaveIsLetGo(t *testing.T) {
	gdb := openDB(t)
	fp := &gapPanel{}
	var fed []bool
	gaps := 0
	in := &Ingest{
		Now: atHour, DB: gdb, Net: netDB(t), Panel: func() Getter { return fp },
		Fed: func(ok bool, _ []NodeState) { fed = append(fed, ok) }, Gapped: func() { gaps++ },
	}
	if err := gdb.Create(&model.State{Key: stateCursor, Value: "900000"}).Error; err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := in.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if err := in.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	var rows []model.PathHour
	gdb.Find(&rows)
	if len(rows) != 1 || rows[0].Accepted != 10 {
		t.Fatalf("rows = %+v, want the one sample counted once", rows)
	}
	if fmt.Sprint(fed) != "[true true true]" || gaps != 1 {
		t.Fatalf("fed = %v, gaps = %d, want three good polls and the gap reported once", fed, gaps)
	}
}

// gapPanel holds one sample at cursor 7 and answers any cursor above it the
// way the panel does: everything, with gap.
type gapPanel struct{}

func (gapPanel) Get(_ context.Context, path string, out any) error {
	var since uint64
	fmt.Sscanf(path[strings.Index(path, "since=")+6:], "%d", &since)
	p := page{Active: true, Samples: []Sample{}, Cursor: 7}
	if since > 7 {
		p.Gap, since = true, 0
	}
	if since < 7 {
		p.Samples = []Sample{{Cursor: 7, NodeID: 1, DateTime: hour + 10, Inbound: "in", Network: "tcp", Prefix: "5.160.7.0/24", SourceKind: "peer", Accepted: 10}}
	}
	raw, _ := json.Marshal(p)
	return json.Unmarshal(raw, out)
}

// TestNothingIsPolledBeforeTheNetworksAreKnown: a sample looked up against
// an empty table would be stored for good with no network and no country.
func TestNothingIsPolledBeforeTheNetworksAreKnown(t *testing.T) {
	gdb := openDB(t)
	fp := &fakePanel{}
	fp.add(Sample{NodeID: 1, DateTime: hour + 10, Inbound: "in", Network: "tcp", Prefix: "5.160.7.0/24", SourceKind: "peer", Accepted: 10})
	in := &Ingest{Now: atHour, DB: gdb, Net: &netinfo.DB{}, Panel: func() Getter { return fp }}
	if err := in.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(fp.asked) != 0 || in.Status().Pending != 0 {
		t.Fatalf("polled with no network table: %v", fp.asked)
	}
	in.Net = netDB(t)
	if err := in.Poll(t.Context()); err != nil || in.Status().Pending != 1 {
		t.Fatalf("with the table: pending %d, %v", in.Status().Pending, err)
	}
}

// TestANodeWithAWrongClockIsNotCounting: its samples are dropped for their
// timestamp, and the feed says so of the node — its paths would otherwise
// read as silent, and silence as a block.
func TestANodeWithAWrongClockIsNotCounting(t *testing.T) {
	gdb := openDB(t)
	fp := &fakePanel{}
	fp.add(Sample{NodeID: 1, DateTime: hour + 10, Inbound: "in", Network: "tcp", Prefix: "5.160.7.0/24", SourceKind: "peer", Accepted: 10})
	fp.add(Sample{NodeID: 2, DateTime: hour - 30*3600, Inbound: "in", Network: "tcp", Prefix: "5.160.7.0/24", SourceKind: "peer", Accepted: 10})
	var got []NodeState
	in := &Ingest{Now: atHour, DB: gdb, Net: netDB(t), Panel: func() Getter { return skewPanel{fakePanel: fp} }, Fed: func(_ bool, nodes []NodeState) { got = nodes }}
	if err := in.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].State != "on" || got[1].State != StateSkewed || in.Status().Skewed != 1 || in.Status().Pending != 1 {
		t.Fatalf("nodes = %+v, status %+v", got, in.Status())
	}
}

// skewPanel is fakePanel listing two nodes as counting, or the nodes it
// names.
type skewPanel struct {
	*fakePanel
	nodes []NodeState
}

func (p skewPanel) Get(ctx context.Context, path string, out any) error {
	if err := p.fakePanel.Get(ctx, path, out); err != nil {
		return err
	}
	if pg, ok := out.(*page); ok {
		pg.Nodes = []NodeState{{ID: 1, State: "on"}, {ID: 2, State: "on"}}
		if p.nodes != nil {
			pg.Nodes = p.nodes
		}
	}
	return nil
}

// TestAnEmptyListStaysAList: a poll listing no node — the deleted one's
// skewed samples still in the panel's buffer — is "every node off", not "not
// known", which would keep the old list counting.
func TestAnEmptyListStaysAList(t *testing.T) {
	fp := &fakePanel{}
	fp.add(Sample{NodeID: 2, DateTime: hour - 30*3600, Inbound: "in", Network: "tcp", Prefix: "5.160.7.0/24", SourceKind: "peer", Accepted: 10})
	got := []NodeState{{ID: 9}}
	in := &Ingest{Now: atHour, DB: openDB(t), Net: netDB(t), Panel: func() Getter { return skewPanel{fp, []NodeState{}} }, Fed: func(_ bool, nodes []NodeState) { got = nodes }}
	if err := in.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got == nil || len(got) != 0 || in.Status().Skewed != 1 {
		t.Fatalf("nodes = %#v, status %+v", got, in.Status())
	}
}

// TestCountingIsTheNodesListedOn: a node listed off, skewed or not listed at
// all (deleted) is not counting; a poll with no list is not known.
func TestCountingIsTheNodesListedOn(t *testing.T) {
	if Counting(nil) != nil {
		t.Fatal("no list read as a list")
	}
	got := Counting([]NodeState{{ID: 1, State: StateNodeOn}, {ID: 2, State: "off"}, {ID: 3, State: StateSkewed}})
	if len(got) != 1 || !got[1] {
		t.Fatalf("counting = %v, want only node 1", got)
	}
	if got := Counting([]NodeState{}); got == nil || len(got) != 0 {
		t.Fatalf("an empty list = %v, want every node off", got)
	}
}

// TestTunnelLinksAndShapesAreRead: the tunnel links
// the panel relays become hourly tunnel rows, added up across polls, and
// the shapes it lists are what Shapes answers.
func TestTunnelLinksAndShapesAreRead(t *testing.T) {
	gdb := openDB(t)
	if dsn := os.Getenv("NX_INSIGHT_PG_DSN"); dsn != "" {
		// The upsert's SQL on PostgreSQL too.
		var err error
		if gdb, err = db.Open(config.Config{Driver: config.DriverPostgres, DSN: dsn}); err != nil {
			t.Fatal(err)
		}
		for _, m := range model.All() {
			gdb.Session(&gorm.Session{AllowGlobalUpdate: true}).Delete(m)
		}
	}
	fp := &fakePanel{shapes: []NodeState{{ID: 3, State: StateNodeOn, Inbounds: []Shape{
		{Tag: "wg-server", Kind: KindEndpoint, Type: "wireguard"},
		{Tag: "vless", Kind: "inbound", Type: "vless", Transport: "ws", Security: "tls", Fronted: true},
	}}}}
	in := &Ingest{Now: atHour, DB: gdb, Net: netDB(t), Panel: func() Getter { return fp }}
	link := func(cursor uint64, failed map[string]uint32) TunnelSample {
		return TunnelSample{
			Cursor: cursor, NodeID: 3, DateTime: hour + 60, Tunnel: "tunnel-to-de", Peer: "de-1", Server: "198.51.100.7:443",
			Side: "dial", Attempts: 3, Up: 1, Failed: failed, Flapped: 1, LifetimeP50: 30,
		}
	}
	fp.tunnels = []TunnelSample{link(1, map[string]uint32{"dial": 1, "timeout": 1})}
	if err := in.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	fp.tunnels = append(fp.tunnels, link(2, map[string]uint32{"preface": 2}))
	if err := in.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := in.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	var rows []model.TunnelHour
	if err := gdb.Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows = %+v", rows)
	}
	r := rows[0]
	if r.Hour != hour || r.Tunnel != "tunnel-to-de" || r.Peer != "de-1" || r.Attempts != 6 || r.Up != 2 ||
		r.FailedDial != 1 || r.FailedTimeout != 1 || r.FailedPreface != 2 || r.Flapped != 2 || r.LifetimeN != 2 || r.Failed() != 4 {
		t.Fatalf("row = %+v", r)
	}
	// A second flush adds into the same row.
	fp.tunnels = append(fp.tunnels, link(3, nil))
	if err := in.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := in.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	gdb.First(&r)
	if r.Attempts != 9 {
		t.Fatalf("attempts after a second flush = %d", r.Attempts)
	}
	sh := in.Shapes()
	if sh[3]["wg-server"].Kind != KindEndpoint || !sh[3]["vless"].Fronted || len(sh) != 1 {
		t.Fatalf("shapes = %+v", sh)
	}
	// Retention drops them after TunnelHourDays.
	if err := Compact(t.Context(), gdb, time.Unix(hour, 0).AddDate(0, 0, model.TunnelHourDays+1)); err != nil {
		t.Fatal(err)
	}
	var n int64
	gdb.Model(&model.TunnelHour{}).Count(&n)
	if n != 0 {
		t.Fatalf("%d tunnel rows outlived their retention", n)
	}
}

// TestFailureSignaturesAreKeptPerCell: the panel relays each failure's
// signature; Insight keeps them by cell and hour in path_sig_hours,
// adds across flushes, refuses keys no node sends, and drops them with the
// hours.
func TestFailureSignaturesAreKeptPerCell(t *testing.T) {
	gdb := openDB(t)
	fp := &fakePanel{}
	in := &Ingest{Now: atHour, DB: gdb, Net: netDB(t), Panel: func() Getter { return fp }}
	fp.add(Sample{
		NodeID: 3, DateTime: hour + 60, Inbound: "vless-reality", Network: "tcp", Prefix: "5.160.7.0/24",
		SourceKind: "peer", Accepted: 4, Failed: map[string]uint32{"tls": 3},
		FailedSig: map[string]uint32{"tls/0/0": 2, "tls/64/1": 1, "made/up/key": 9},
	})
	if err := in.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := in.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	fp.add(Sample{
		NodeID: 3, DateTime: hour + 120, Inbound: "vless-reality", Network: "tcp", Prefix: "5.160.8.0/24",
		SourceKind: "peer", Accepted: 1, FailedSig: map[string]uint32{"tls/0/0": 5},
	})
	if err := in.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := in.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	var sigs []model.PathSigHour
	if err := gdb.Order("sig").Find(&sigs).Error; err != nil {
		t.Fatal(err)
	}
	got := map[string]uint64{}
	for _, s := range sigs {
		if s.Hour != hour || s.NodeID != 3 || s.ClientASN != 44244 {
			t.Errorf("signature row %+v is not the cell's", s)
		}
		got[s.Sig] = s.N
	}
	if len(got) != 2 || got["tls/0/0"] != 7 || got["tls/64/1"] != 1 {
		t.Fatalf("signatures = %v, want tls/0/0=7 and tls/64/1=1, the made-up key dropped", got)
	}

	if err := Compact(t.Context(), gdb, time.Unix(hour, 0).AddDate(0, 0, PathHourDays+2)); err != nil {
		t.Fatal(err)
	}
	var left int64
	gdb.Model(&model.PathSigHour{}).Count(&left)
	if left != 0 {
		t.Errorf("%d signature rows outlived their hours", left)
	}
}

// TestARefusalIsCountedAndAddsUpOnOlderRows: the node's refused count is
// kept per cell, and a database from before the column takes it on rows it
// already held (not null, default 0: a NULL would swallow every addition).
func TestARefusalIsCountedAndAddsUpOnOlderRows(t *testing.T) {
	gdb := openDB(t)
	row := model.PathHour{
		Hour: hour, PathCell: model.PathCell{NodeID: 2, Inbound: "vless-in", ClientASN: 44244, Country: "IR", Region: "Isfahan", Network: "tcp", SourceKind: "peer"},
		PathCounters: model.PathCounters{Accepted: 5, Authed: 5},
	}
	if err := gdb.Create(&row).Error; err != nil {
		t.Fatal(err)
	}
	if err := gdb.Exec("ALTER TABLE path_hours DROP COLUMN refused").Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(gdb); err != nil {
		t.Fatal(err)
	}
	fp := &fakePanel{}
	in := &Ingest{Now: atHour, DB: gdb, Net: netDB(t), Panel: func() Getter { return fp }}
	fp.add(Sample{NodeID: 2, DateTime: hour + 60, Inbound: "vless-in", Network: "tcp", Prefix: "5.160.7.0/24", SourceKind: "peer", Accepted: 3, Refused: 3})
	if err := in.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := in.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	var got model.PathHour
	if err := gdb.First(&got, row.ID).Error; err != nil {
		t.Fatal(err)
	}
	if got.Accepted != 8 || got.Authed != 5 || got.Refused != 3 {
		t.Fatalf("row = %+v", got.PathCounters)
	}
}

// TestUnlistedNeedsThePanelsOwnAnswer: an inbound is unlisted only by a poll
// that worked, lately, and lists the node without it (or not the node at
// all); a failed poll, an old answer and a panel that lists no nodes or no
// inbounds say nothing. The remark comes with the list when the panel has it.
func TestUnlistedNeedsThePanelsOwnAnswer(t *testing.T) {
	now := time.Now()
	in := &Ingest{Now: func() time.Time { return now }}
	check := func(what string, want map[string]bool) {
		t.Helper()
		gone := in.Unlisted()
		for path, w := range want {
			node, tag := uint(1), path
			if n, rest, ok := strings.Cut(path, "/"); ok {
				id, _ := strconv.Atoi(n)
				node, tag = uint(id), rest
			}
			if got := gone(node, tag); got != w {
				t.Errorf("%s: %s unlisted = %v, want %v", what, path, got, w)
			}
		}
	}
	take := func(body string) {
		t.Helper()
		var p page
		if err := json.Unmarshal([]byte(body), &p); err != nil {
			t.Fatal(err)
		}
		in.take(p)
	}
	nothing := map[string]bool{"1/a": false, "1/old": false, "9/a": false}
	check("before a poll", nothing)
	take(`{"active":true}`)
	check("a panel that lists no nodes", nothing)
	take(`{"active":true,"nodes":[{"id":1,"state":"on"}]}`)
	check("a panel that lists no inbounds", map[string]bool{"1/a": false, "1/old": false, "9/a": true})
	take(`{"active":true,"nodes":[{"id":1,"state":"on","inbounds":[{"tag":"a","kind":"inbound","type":"vless","remark":"Finland"}]},{"id":2,"state":"unknown","inbounds":[]}]}`)
	listed := map[string]bool{"1/a": false, "1/old": true, "2/a": true, "9/a": true}
	check("a whole list", listed)
	if r := in.Shapes()[1]["a"].Remark; r != "Finland" {
		t.Errorf("remark = %q", r)
	}
	in.setError(errors.New("panel is down"))
	check("a failed poll", nothing)
	take(`{"active":true,"nodes":[{"id":1,"state":"on","inbounds":[{"tag":"a"}]}]}`)
	now = now.Add(listFor + time.Second)
	check("an answer from long ago", nothing)
}
