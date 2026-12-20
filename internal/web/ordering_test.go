package web

import (
	"net/http"
	"testing"
	"time"

	"github.com/nx-panel/insight/internal/model"
)

// TestTheOrderingPage: the page reads the ordering and the nodes and
// inbounds seen in the last week, and saves the switch and the lists
// cleaned; it needs a sign-in.
func TestTheOrderingPage(t *testing.T) {
	e := newEnv(t)
	if code := e.call("GET", "/api/ordering", nil, nil); code != http.StatusUnauthorized {
		t.Fatalf("signed out = %d", code)
	}
	e.call("POST", "/api/login", map[string]string{"username": "admin", "password": "admin-secret-1"}, nil)
	hour := time.Now().Truncate(time.Hour).Unix()
	for _, c := range []model.PathCell{{NodeID: 2, Inbound: "vless", ClientASN: 44244}, {NodeID: 1, Inbound: "trojan", ClientASN: 44244}} {
		e.db.Create(&model.PathHour{Hour: hour, PathCell: c})
	}
	type view struct {
		Off           bool     `json:"off"`
		LeaveNodes    []uint   `json:"leaveNodes"`
		LeaveInbounds []string `json:"leaveInbounds"`
		SeenNodes     []uint   `json:"seenNodes"`
		SeenInbounds  []string `json:"seenInbounds"`
	}
	var v view
	if code := e.call("GET", "/api/ordering", nil, &v); code != http.StatusOK || v.Off || len(v.SeenNodes) != 2 || v.SeenNodes[0] != 1 ||
		len(v.SeenInbounds) != 2 || v.SeenInbounds[0] != "trojan" || v.LeaveNodes == nil {
		t.Fatalf("first read = %d %+v", code, v)
	}
	if code := e.call("PUT", "/api/ordering", map[string]any{"off": true, "leaveNodes": []uint{2, 2}, "leaveInbounds": []string{" vless "}}, &v); code != http.StatusOK ||
		!v.Off || len(v.LeaveNodes) != 1 || v.LeaveInbounds[0] != "vless" {
		t.Fatalf("saved = %d %+v", code, v)
	}
	if code := e.call("PUT", "/api/ordering", map[string]any{"off": "yes"}, nil); code != http.StatusBadRequest {
		t.Fatalf("a bad body = %d", code)
	}
}
