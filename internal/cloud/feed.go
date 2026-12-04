package cloud

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// The feeds NX's cloud publishes from the pooled counts, beside its
// report: what the operators' own readings say, voted per contributor,
// never a model's words. Disruption is hourly and public: per client
// network and region, every strategy together, whether it was fine,
// degraded or out in the hour just closed. Strategies is daily and for
// licensed contributors: per client network, region and strategy, whether
// it worked, was degraded or was blocked the day before. Both are signed
// with the feed key over FeedContext; one that does not verify is kept
// out. Insight reads them while Mode B is on, every FeedEvery.
const (
	FeedContext        = "nx-insight-feed-v1:"
	FeedRequestContext = "nx-insight-feed-request-v1:"
	// FeedEvery is how often the feeds are asked for: the disruption feed
	// changes once an hour.
	FeedEvery = 30 * time.Minute
)

const (
	stateFeedDisruption = "cloud_feed_disruption"
	stateFeedStrategies = "cloud_feed_strategies"
	stateFeedChecked    = "cloud_feed_checked"
	stateFeedErr        = "cloud_feed_error"
)

// DisruptionFeed is the hourly feed.
type DisruptionFeed struct {
	V           int    `json:"v"`
	Kind        string `json:"kind"`
	Hour        int64  `json:"hour"`
	GeneratedAt int64  `json:"generated_at"`
	Countries   []struct {
		CC       string        `json:"cc"`
		Networks []NetworkCell `json:"networks"`
	} `json:"countries"`
}

// NetworkCell is one client network's reading: ok, degraded or outage.
type NetworkCell struct {
	ASN          uint32  `json:"asn"`
	Region       string  `json:"region"`
	Status       string  `json:"status"`
	Confidence   float64 `json:"confidence"`
	Contributors string  `json:"contributors"`
}

// StrategiesFeed is the daily feed.
type StrategiesFeed struct {
	V           int    `json:"v"`
	Kind        string `json:"kind"`
	Day         int64  `json:"day"`
	GeneratedAt int64  `json:"generated_at"`
	Countries   []struct {
		CC    string         `json:"cc"`
		Cells []StrategyCell `json:"cells"`
	} `json:"countries"`
}

// StrategyCell is one strategy from one client network: works, degraded
// or blocked, with the weighted median success in percent.
type StrategyCell struct {
	ASN          uint32  `json:"asn"`
	Region       string  `json:"region"`
	Strategy     string  `json:"strategy"`
	Status       string  `json:"status"`
	Confidence   float64 `json:"confidence"`
	Success      int     `json:"success"`
	Contributors string  `json:"contributors"`
}

// heldFeed is a feed as stored: NX's bytes and signature, and the ETag
// to ask with.
type heldFeed struct {
	Payload string `json:"payload"`
	Sig     string `json:"sig"`
	ETag    string `json:"etag"`
	// LicensedOnly is the strategies feed refused to a free install.
	LicensedOnly bool `json:"licensedOnly,omitempty"`
}

// Feeds are the feeds Insight holds, verified; nil for one it has none of.
type Feeds struct {
	Disruption *DisruptionFeed `json:"disruption"`
	Strategies *StrategiesFeed `json:"strategies"`
	// LicensedOnly says the strategies feed goes to licensed panels only.
	LicensedOnly bool   `json:"licensedOnly"`
	CheckedAt    int64  `json:"checkedAt"`
	Error        string `json:"error,omitempty"`
}

func (c *Cloud) heldFeed(ctx context.Context, key string) heldFeed {
	var h heldFeed
	if raw := c.state(ctx, key); raw != "" {
		_ = json.Unmarshal([]byte(raw), &h)
	}
	return h
}

func (c *Cloud) verifyFeed(payload, sig, kind string, out any) error {
	raw, err := base64.StdEncoding.DecodeString(sig)
	if err != nil || !ed25519.Verify(c.feed(), append([]byte(FeedContext), payload...), raw) {
		return fmt.Errorf("the %s feed's signature does not verify", kind)
	}
	var head struct {
		V    int    `json:"v"`
		Kind string `json:"kind"`
	}
	if json.Unmarshal([]byte(payload), &head) != nil || head.V != 1 || head.Kind != kind {
		return fmt.Errorf("the %s feed is not a version 1 %s feed", kind, kind)
	}
	return json.Unmarshal([]byte(payload), out)
}

// Feeds reads the feeds held.
func (c *Cloud) Feeds(ctx context.Context) Feeds {
	f := Feeds{Error: c.state(ctx, stateFeedErr)}
	if h := c.heldFeed(ctx, stateFeedDisruption); h.Payload != "" {
		var d DisruptionFeed
		if c.verifyFeed(h.Payload, h.Sig, "disruption", &d) == nil {
			f.Disruption = &d
		}
	}
	s := c.heldFeed(ctx, stateFeedStrategies)
	f.LicensedOnly = s.LicensedOnly
	if s.Payload != "" {
		var st StrategiesFeed
		if c.verifyFeed(s.Payload, s.Sig, "strategies", &st) == nil {
			f.Strategies = &st
		}
	}
	if v := c.state(ctx, stateFeedChecked); v != "" {
		_, _ = fmt.Sscan(v, &f.CheckedAt)
	}
	return f
}

// checkFeeds asks for both feeds at most every FeedEvery, Mode B on.
func (c *Cloud) checkFeeds(ctx context.Context, now time.Time) {
	var last int64
	_, _ = fmt.Sscan(c.state(ctx, stateFeedChecked), &last)
	if now.Unix()-last < int64(FeedEvery/time.Second) {
		return
	}
	_ = c.put(ctx, stateFeedChecked, fmt.Sprint(now.Unix()))
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	msgs := []string{}
	if err := c.fetchDisruption(ctx); err != nil {
		msgs = append(msgs, err.Error())
	}
	if err := c.fetchStrategies(ctx, now); err != nil {
		msgs = append(msgs, err.Error())
	}
	_ = c.put(ctx, stateFeedErr, strings.Join(msgs, "; "))
}

func (c *Cloud) fetchDisruption(ctx context.Context) error {
	held := c.heldFeed(ctx, stateFeedDisruption)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url()+"/v1/feed/disruption", nil)
	if err != nil {
		return err
	}
	if held.ETag != "" {
		req.Header.Set("If-None-Match", held.ETag)
	}
	res, err := c.http().Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == http.StatusNotModified:
		return nil
	case res.StatusCode == http.StatusNotFound:
		return nil // none published yet
	case res.StatusCode != http.StatusOK:
		return fmt.Errorf("the disruption feed: the cloud answered %d", res.StatusCode)
	}
	var b struct {
		Payload string `json:"payload"`
		Sig     string `json:"sig"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(&b); err != nil {
		return err
	}
	var d DisruptionFeed
	if err := c.verifyFeed(b.Payload, b.Sig, "disruption", &d); err != nil {
		return err
	}
	raw, _ := json.Marshal(heldFeed{Payload: b.Payload, Sig: b.Sig, ETag: res.Header.Get("ETag")})
	return c.put(ctx, stateFeedDisruption, string(raw))
}

func (c *Cloud) fetchStrategies(ctx context.Context, now time.Time) error {
	k, err := c.key(ctx)
	if err != nil {
		return err
	}
	held := c.heldFeed(ctx, stateFeedStrategies)
	body, _ := json.Marshal(map[string]any{"ts": now.Unix(), "etag": held.ETag})
	var answer struct {
		New     bool   `json:"new"`
		ETag    string `json:"etag"`
		Payload string `json:"payload"`
		Sig     string `json:"sig"`
	}
	if err := c.post(ctx, k, "/v1/feed/strategies", body, FeedRequestContext, nil, &answer); err != nil {
		var se *sendError
		if errors.As(err, &se) && se.msg == "licensed_only" {
			// A free install: the feed is not for it; what it held goes.
			raw, _ := json.Marshal(heldFeed{LicensedOnly: true})
			return c.put(ctx, stateFeedStrategies, string(raw))
		}
		if errors.As(err, &se) && se.msg == "contribute_first" {
			return errors.New("the strategies feed goes to contributors: no batch of this install reached the cloud in the last 72 hours")
		}
		return err
	}
	if !answer.New {
		return nil
	}
	var s StrategiesFeed
	if err := c.verifyFeed(answer.Payload, answer.Sig, "strategies", &s); err != nil {
		return err
	}
	raw, _ := json.Marshal(heldFeed{Payload: answer.Payload, Sig: answer.Sig, ETag: answer.ETag})
	return c.put(ctx, stateFeedStrategies, string(raw))
}

// Prior is the strategies feed as the order hints read it: per client
// network, per strategy, a score in [0, 1] — works high, blocked low —
// for paths Insight has too little of its own data on.
func (c *Cloud) Prior(ctx context.Context) map[uint32]map[string]float64 {
	if !c.On(ctx) {
		return nil
	}
	f := c.Feeds(ctx)
	if f.Strategies == nil {
		return nil
	}
	out := map[uint32]map[string]float64{}
	for _, country := range f.Strategies.Countries {
		for _, cell := range country.Cells {
			score := PriorScore(cell.Status)
			m := out[cell.ASN]
			if m == nil {
				m = map[string]float64{}
				out[cell.ASN] = m
			}
			// Regions of one network: the worst decides, as a client of any of them may be served.
			if have, ok := m[cell.Strategy]; !ok || score < have {
				m[cell.Strategy] = score
			}
		}
	}
	return out
}

// PriorScore is a status as an order score: below any path of Insight's
// own that works, above one of its own that is degraded (-1).
func PriorScore(status string) float64 {
	switch status {
	case "works":
		return 0.8
	case "degraded":
		return 0.4
	default:
		return 0.05
	}
}

// StrategyOf is a shape as the cloud's strategy: protocol, transport,
// security and front, as a batch cell spells them.
func StrategyOf(typ, transport, sec string, fronted bool) string {
	t := token(transport)
	if t == "" {
		t = "-"
	}
	s := security(sec)
	if s == "" {
		s = "none"
	}
	return strings.Join([]string{token(typ), t, s, front(fronted)}, "/")
}
