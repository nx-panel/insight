package web

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nx-panel/insight/internal/cloud"
	"github.com/nx-panel/insight/internal/model"
)

// Mode B in the admin web (internal/cloud): the switch, what was sent,
// NX's report.

func (s *Server) mountCloud(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/cloud", s.signedIn(s.handleCloudGet))
	mux.HandleFunc("PUT /api/cloud", s.signedIn(s.handleCloudPut))
	mux.HandleFunc("GET /api/cloud/batches/{hour}", s.signedIn(s.handleCloudBatch))
	mux.HandleFunc("POST /api/cloud/report", s.signedIn(s.handleCloudReport))
	mux.HandleFunc("GET /api/cloud/feed", s.signedIn(s.handleCloudFeed))
}

// feedNetwork is one of this panel's client networks as NX's feeds see it:
// its status the last hour, its strategies the day before, which of this
// panel's inbounds have each strategy's shape, and the working strategies
// none of them has.
type feedNetwork struct {
	ASN        uint32              `json:"asn"`
	Org        string              `json:"org"`
	Accepted   uint64              `json:"accepted"`
	Disruption []cloud.NetworkCell `json:"disruption"`
	Strategies []feedStrategy      `json:"strategies"`
	Lacking    []string            `json:"lacking"`
}

type feedStrategy struct {
	cloud.StrategyCell
	Inbounds []feedInbound `json:"inbounds"`
}

type feedInbound struct {
	Node uint   `json:"node"`
	Name string `json:"name"`
	Tag  string `json:"tag"`
}

type feedView struct {
	CheckedAt    int64         `json:"checkedAt"`
	Error        string        `json:"error,omitempty"`
	LicensedOnly bool          `json:"licensedOnly"`
	Hour         int64         `json:"hour"`
	Day          int64         `json:"day"`
	Networks     []feedNetwork `json:"networks"`
	// Markets are the client countries NX keeps, as the page names them.
	Markets []string `json:"markets"`
}

// feedNetworks is how many of this panel's busiest client networks the page shows.
const feedNetworks = 30

// handleCloudFeed is GET /api/cloud/feed: the feeds, read for this
// panel's own client networks of the last seven days, busiest first.
func (s *Server) handleCloudFeed(w http.ResponseWriter, r *http.Request, _ model.Admin) {
	if s.cloud == nil {
		writeCode(w, http.StatusNotFound, "not_found", "Mode B is not available")
		return
	}
	f := s.cloud.Feeds(r.Context())
	v := feedView{CheckedAt: f.CheckedAt, Error: f.Error, LicensedOnly: f.LicensedOnly, Networks: []feedNetwork{}, Markets: cloud.Markets}
	var mine []struct {
		ClientASN uint32
		Accepted  uint64
	}
	since := time.Now().Add(-7 * 24 * time.Hour).Truncate(time.Hour).Unix()
	if err := s.db.WithContext(r.Context()).Model(&model.PathHour{}).Select("client_asn, SUM(accepted) AS accepted").
		Where("hour >= ? AND client_asn <> 0", since).Group("client_asn").Order("accepted DESC").Limit(feedNetworks).Scan(&mine).Error; err != nil {
		serverError(w, err)
		return
	}
	// Each strategy's inbounds on this panel, by the shapes the panel names.
	have := map[string][]feedInbound{}
	if s.ingest != nil {
		names := map[uint]string{}
		var nodes []model.NodeNetinfo
		if err := s.db.WithContext(r.Context()).Find(&nodes).Error; err != nil {
			serverError(w, fmt.Errorf("the nodes' names: %w", err))
			return
		}
		for _, n := range nodes {
			names[n.NodeID] = n.Name
		}
		for node, inbounds := range s.ingest.Shapes() {
			for tag, sh := range inbounds {
				st := cloud.StrategyOf(sh.Type, sh.Transport, sh.Security, sh.Fronted)
				have[st] = append(have[st], feedInbound{Node: node, Name: names[node], Tag: tag})
			}
		}
		for _, list := range have {
			slices.SortFunc(list, func(a, b feedInbound) int { return cmp.Or(cmp.Compare(a.Node, b.Node), strings.Compare(a.Tag, b.Tag)) })
		}
	}
	if f.Disruption != nil {
		v.Hour = f.Disruption.Hour
	}
	if f.Strategies != nil {
		v.Day = f.Strategies.Day
	}
	for _, m := range mine {
		n := feedNetwork{ASN: m.ClientASN, Accepted: m.Accepted, Disruption: []cloud.NetworkCell{}, Strategies: []feedStrategy{}, Lacking: []string{}}
		if s.net != nil {
			n.Org = s.net.Org(m.ClientASN)
		}
		if f.Disruption != nil {
			for _, c := range f.Disruption.Countries {
				for _, x := range c.Networks {
					if x.ASN == m.ClientASN {
						n.Disruption = append(n.Disruption, x)
					}
				}
			}
		}
		working := map[string]bool{}
		if f.Strategies != nil {
			for _, c := range f.Strategies.Countries {
				for _, x := range c.Cells {
					if x.ASN != m.ClientASN {
						continue
					}
					n.Strategies = append(n.Strategies, feedStrategy{StrategyCell: x, Inbounds: append([]feedInbound{}, have[x.Strategy]...)})
					if x.Status == "works" && len(have[x.Strategy]) == 0 {
						working[x.Strategy] = true
					}
				}
			}
		}
		for st := range working {
			n.Lacking = append(n.Lacking, st)
		}
		slices.Sort(n.Lacking)
		if len(n.Disruption) > 0 || len(n.Strategies) > 0 {
			v.Networks = append(v.Networks, n)
		}
	}
	writeJSON(w, http.StatusOK, v)
}

type cloudView struct {
	cloud.Status
	Report cloud.Held `json:"report"`
	// Orgs names the report's networks from this install's own ASN table,
	// by AS number: NX leaves a finding's org empty when too few
	// contributors sent the same name, and the report itself stays as NX
	// signed it.
	Orgs map[string]string `json:"orgs"`
}

func (s *Server) cloudView(r *http.Request) (cloudView, error) {
	st, err := s.cloud.Status(r.Context())
	if err != nil {
		return cloudView{}, err
	}
	held := s.cloud.Held(r.Context())
	return cloudView{Status: st, Report: held, Orgs: s.reportOrgs(held.Report)}, nil
}

// reportOrgs is the local name of every network a report names, its
// clients' and its hosts'.
func (s *Server) reportOrgs(rep *cloud.Report) map[string]string {
	orgs := map[string]string{}
	if rep == nil || s.net == nil {
		return orgs
	}
	for _, c := range rep.Countries {
		for _, f := range c.Findings {
			for _, asn := range []uint32{f.ASN, f.NodeASN} {
				if asn == 0 {
					continue
				}
				if org := s.net.Org(asn); org != "" {
					orgs[strconv.FormatUint(uint64(asn), 10)] = org
				}
			}
		}
	}
	return orgs
}

// handleCloudGet is GET /api/cloud. Opening the page is also the moment
// Insight asks NX for a newer report: in the background, at most once every
// cloud.ReportGap.
func (s *Server) handleCloudGet(w http.ResponseWriter, r *http.Request, _ model.Admin) {
	if s.cloud == nil {
		writeCode(w, http.StatusNotFound, "not_found", "Mode B is not available")
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), time.Minute)
		defer cancel()
		_ = s.cloud.CheckReport(ctx, false)
	}()
	v, err := s.cloudView(r)
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// handleCloudPut is PUT /api/cloud {on?, countries?}: the switch, the
// client countries shared, or both (the countries first, so an on shares
// only them from its first batch). A panel that cannot be reached leaves
// Mode B on with the key waiting to be registered; the answer says so in
// error. A choice of countries outside cloud.Markets is a 400.
func (s *Server) handleCloudPut(w http.ResponseWriter, r *http.Request, _ model.Admin) {
	if s.cloud == nil {
		writeCode(w, http.StatusNotFound, "not_found", "Mode B is not available")
		return
	}
	var body struct {
		On        *bool     `json:"on"`
		Countries *[]string `json:"countries"`
	}
	if decode(r, &body) != nil || (body.On == nil && body.Countries == nil) {
		badBody(w)
		return
	}
	if body.Countries != nil {
		switch err := s.cloud.SetCountries(r.Context(), *body.Countries); {
		case errors.Is(err, cloud.ErrCountries):
			writeCode(w, http.StatusBadRequest, "bad_countries", err.Error())
			return
		case err != nil:
			serverError(w, err)
			return
		}
	}
	var err error
	if body.On != nil {
		err = s.cloud.SetOn(r.Context(), *body.On)
	}
	v, verr := s.cloudView(r)
	if verr != nil {
		serverError(w, verr)
		return
	}
	if err != nil {
		v.Error = err.Error()
	}
	writeJSON(w, http.StatusOK, v)
}

// handleCloudBatch is one hour's batch as it went (or goes) out.
func (s *Server) handleCloudBatch(w http.ResponseWriter, r *http.Request, _ model.Admin) {
	if s.cloud == nil {
		writeCode(w, http.StatusNotFound, "not_found", "Mode B is not available")
		return
	}
	hour, err := strconv.ParseInt(r.PathValue("hour"), 10, 64)
	if err != nil {
		badBody(w)
		return
	}
	b, err := s.cloud.Sent(r.Context(), hour)
	if err != nil {
		writeCode(w, http.StatusNotFound, "not_found", "no batch of that hour")
		return
	}
	writeJSON(w, http.StatusOK, b)
}

// handleCloudReport asks NX now; once a minute at most.
func (s *Server) handleCloudReport(w http.ResponseWriter, r *http.Request, _ model.Admin) {
	if s.cloud == nil {
		writeCode(w, http.StatusNotFound, "not_found", "Mode B is not available")
		return
	}
	if !s.forced.allow(time.Minute) {
		writeCode(w, http.StatusTooManyRequests, "too_soon", "asked less than a minute ago")
		return
	}
	_ = s.cloud.CheckReport(r.Context(), true)
	v, err := s.cloudView(r)
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}
