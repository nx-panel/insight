package web

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nx-panel/insight/internal/cloud"
	"github.com/nx-panel/insight/internal/model"
	"github.com/nx-panel/insight/internal/netinfo"
)

// TestReportOrgsNameTheReportsNetworks: NX may send a finding with no org;
// the page then names the network, client or host, from this install's own
// ASN table, and the report itself is left as NX signed it.
func TestReportOrgsNameTheReportsNetworks(t *testing.T) {
	asns, err := netinfo.ReadASN(strings.NewReader("5.160.0.0\t5.160.255.255\t197207\tIR\tMCCI-AS Mobile Communication Company of Iran PLC\n" +
		"5.161.0.0\t5.161.255.255\t24940\tDE\tHETZNER-AS\n"))
	if err != nil {
		t.Fatal(err)
	}
	net := &netinfo.DB{}
	net.SetASN(asns)
	s := &Server{net: net}
	rep := &cloud.Report{Countries: []cloud.ReportCountry{{CC: "IR", Findings: []cloud.Finding{
		{Code: "strategy_works", ASN: 197207},
		{Code: "hosting_blocked", ASN: 197207, NodeASN: 24940},
		{Code: "asn_outage", ASN: 64512},
	}}}}
	got := s.reportOrgs(rep)
	if got["197207"] != "MCCI-AS Mobile Communication Company of Iran PLC" || got["24940"] != "HETZNER-AS" || len(got) != 2 {
		t.Fatalf("orgs = %v", got)
	}
	if rep.Countries[0].Findings[0].Org != "" {
		t.Fatal("the held report was changed")
	}
	if n := len(s.reportOrgs(nil)); n != 0 || (&Server{}).reportOrgs(rep) == nil {
		t.Fatal("no report or no table must answer an empty map")
	}
}

// TestTheSharedCountriesAreChosenOnThePage: PUT /api/cloud takes the
// countries alone, of the markets only, and the page reads them back.
func TestTheSharedCountriesAreChosenOnThePage(t *testing.T) {
	e := newEnvFull(t, nil, &cloud.Cloud{URL: "http://127.0.0.1:1"})
	e.call("POST", "/api/login", map[string]string{"username": "admin", "password": "admin-secret-1"}, nil)
	var v struct {
		On        bool     `json:"on"`
		Countries []string `json:"countries"`
		Markets   []string `json:"markets"`
	}
	if code := e.call("GET", "/api/cloud", nil, &v); code != http.StatusOK || !slices.Equal(v.Countries, cloud.Markets) || !slices.Equal(v.Markets, cloud.Markets) {
		t.Fatalf("get = %d %+v", code, v)
	}
	if code := e.call("PUT", "/api/cloud", map[string]any{"countries": []string{"RU", "IR"}}, &v); code != http.StatusOK || v.On || !slices.Equal(v.Countries, []string{"IR", "RU"}) {
		t.Fatalf("put = %d %+v", code, v)
	}
	for _, bad := range []any{map[string]any{"countries": []string{"DE"}}, map[string]any{"countries": []string{}}, map[string]any{}} {
		if code := e.call("PUT", "/api/cloud", bad, nil); code != http.StatusBadRequest {
			t.Errorf("put %v = %d", bad, code)
		}
	}
	if e.call("GET", "/api/cloud", nil, &v); !slices.Equal(v.Countries, []string{"IR", "RU"}) {
		t.Fatalf("after the refusals: %+v", v)
	}
}

// TestTheFeedIsReadForThisPanelsNetworks: the page gets NX's feeds for
// the panel's own client networks only, with the working strategies it
// has no inbound for.
func TestTheFeedIsReadForThisPanelsNetworks(t *testing.T) {
	nx := &cloud.Cloud{URL: "http://127.0.0.1:1"}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	nx.SetFeedKey(pub)
	e := newEnvFull(t, nil, nx)
	e.call("POST", "/api/login", map[string]string{"username": "admin", "password": "admin-secret-1"}, nil)
	put := func(key, payload string) {
		sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, append([]byte(cloud.FeedContext), payload...)))
		raw, _ := json.Marshal(map[string]string{"payload": payload, "sig": sig, "etag": "x"})
		if err := model.PutState(e.db, key, string(raw)); err != nil {
			t.Fatal(err)
		}
	}
	put("cloud_feed_disruption", `{"v":1,"kind":"disruption","hour":7200,"countries":[{"cc":"IR","networks":[{"asn":44244,"region":"Tehran","status":"ok","confidence":1,"contributors":"5-9"},{"asn":58224,"region":"","status":"outage","confidence":1,"contributors":"5-9"}]}]}`)
	put("cloud_feed_strategies", `{"v":1,"kind":"strategies","day":0,"countries":[{"cc":"IR","cells":[{"asn":44244,"region":"Tehran","strategy":"trojan/ws/tls/cdn","status":"works","confidence":1,"success":95,"contributors":"5-9"}]}]}`)
	hour := time.Now().Truncate(time.Hour).Unix()
	if err := e.db.Create(&model.PathHour{Hour: hour, PathCell: model.PathCell{NodeID: 1, Inbound: "x", ClientASN: 44244, Country: "IR", Network: "tcp"}, PathCounters: model.PathCounters{Accepted: 10}}).Error; err != nil {
		t.Fatal(err)
	}
	var v struct {
		Hour     int64    `json:"hour"`
		Markets  []string `json:"markets"`
		Networks []struct {
			ASN        uint32           `json:"asn"`
			Disruption []map[string]any `json:"disruption"`
			Strategies []map[string]any `json:"strategies"`
			Lacking    []string         `json:"lacking"`
		} `json:"networks"`
	}
	if code := e.call("GET", "/api/cloud/feed", nil, &v); code != http.StatusOK {
		t.Fatalf("feed = %d", code)
	}
	if v.Hour != 7200 || len(v.Networks) != 1 || v.Networks[0].ASN != 44244 || len(v.Networks[0].Disruption) != 1 || len(v.Networks[0].Strategies) != 1 || !slices.Equal(v.Networks[0].Lacking, []string{"trojan/ws/tls/cdn"}) {
		t.Fatalf("feed = %+v", v)
	}
	// The page names the countries NX keeps from the answer, not from a list of its own.
	if !slices.Equal(v.Markets, cloud.Markets) {
		t.Fatalf("markets = %v", v.Markets)
	}
}
