package web

import (
	"context"
	"log"
	"net/http"
	"slices"
	"time"

	"gorm.io/gorm"

	"github.com/nx-panel/insight/internal/hints"
	"github.com/nx-panel/insight/internal/model"
)

// The subscription ordering: whether Insight orders the panel's
// subscriptions by what works, and which nodes and inbounds it leaves out.

func (s *Server) mountOrdering(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/ordering", s.signedIn(s.handleOrderingGet))
	mux.HandleFunc("PUT /api/ordering", s.signedIn(s.handleOrderingPut))
}

// orderingView is the ordering and, to pick from, the nodes and inbound
// tags Insight saw in the last week or has a shape for: NX's feed ranks a
// path before it has traffic, so such a one can be left out too.
type orderingView struct {
	hints.Ordering
	SeenNodes    []uint   `json:"seenNodes"`
	SeenInbounds []string `json:"seenInbounds"`
	// PushError is why the panel does not have a saved change yet; the next
	// flush tries again.
	PushError string `json:"pushError,omitempty"`
}

func (s *Server) orderingView(ctx context.Context) (orderingView, error) {
	o, err := hints.LoadOrdering(ctx, s.db)
	if err != nil {
		return orderingView{}, err
	}
	v := orderingView{Ordering: o, SeenNodes: []uint{}, SeenInbounds: []string{}}
	since := time.Now().Add(-7 * 24 * time.Hour).Truncate(time.Hour).Unix()
	week := func() *gorm.DB { return s.db.WithContext(ctx).Model(&model.PathHour{}).Where("hour >= ?", since) }
	if err := week().Distinct().Order("node_id").Pluck("node_id", &v.SeenNodes).Error; err != nil {
		return v, err
	}
	if err := week().Distinct().Where("inbound <> ''").Order("inbound").Pluck("inbound", &v.SeenInbounds).Error; err != nil {
		return v, err
	}
	if s.hints != nil && s.hints.Strategies != nil {
		for node, tags := range s.hints.Strategies() {
			v.SeenNodes = append(v.SeenNodes, node)
			for tag := range tags {
				v.SeenInbounds = append(v.SeenInbounds, tag)
			}
		}
		slices.Sort(v.SeenNodes)
		slices.Sort(v.SeenInbounds)
		v.SeenNodes, v.SeenInbounds = slices.Compact(v.SeenNodes), slices.Compact(v.SeenInbounds)
	}
	return v, nil
}

func (s *Server) handleOrderingGet(w http.ResponseWriter, r *http.Request, _ model.Admin) {
	v, err := s.orderingView(r.Context())
	if err != nil {
		writeCode(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// handleOrderingPut saves the ordering and pushes at once, so turning it
// off gives the panel its own order back now, not at the next flush.
func (s *Server) handleOrderingPut(w http.ResponseWriter, r *http.Request, _ model.Admin) {
	var o hints.Ordering
	if err := decode(r, &o); err != nil {
		writeCode(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if s.hints != nil {
		if err := s.hints.Look(r.Context()); err != nil {
			writeCode(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
	}
	if _, err := hints.SaveOrdering(r.Context(), s.db, o); err != nil {
		writeCode(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	pushError := ""
	if s.hints != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		if err := s.hints.Push(ctx); err != nil {
			log.Printf("hints: after the ordering changed: %v", err)
			pushError = err.Error()
		}
		cancel()
	}
	v, err := s.orderingView(r.Context())
	if err != nil {
		writeCode(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	v.PushError = pushError
	writeJSON(w, http.StatusOK, v)
}
