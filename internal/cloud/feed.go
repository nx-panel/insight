package cloud

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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
	// stateFeedStrategiesRev is a short mark of what stateFeedStrategies
	// holds, written with it: what a reader compares to know the feed it
	// verified is still the one stored, without loading the feed.
	stateFeedStrategiesRev = "cloud_feed_strategies_rev"
	stateFeedChecked       = "cloud_feed_checked"
	stateFeedErr           = "cloud_feed_error"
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
	if err := json.Unmarshal([]byte(payload), out); err != nil {
		return fmt.Errorf("the %s feed does not read: %w", kind, err)
	}
	return nil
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

// checkFeeds asks for both feeds at most every FeedEvery, Mode B on. What
// it learns is kept only while the consent it began under is in force
// (putUnder): a fetch still on its way when Mode B is turned off writes
// nothing back.
func (c *Cloud) checkFeeds(ctx context.Context, now time.Time) {
	consent := c.state(ctx, stateOn)
	if consent == "" {
		return
	}
	var last int64
	_, _ = fmt.Sscan(c.state(ctx, stateFeedChecked), &last)
	if now.Unix()-last < int64(FeedEvery/time.Second) {
		return
	}
	_ = c.putUnder(ctx, consent, stateFeedChecked, fmt.Sprint(now.Unix()))
	// The fetches have feedTimeout; what they said is written under the
	// caller's context, so a cloud that hangs still leaves its error.
	fetch, cancel := context.WithTimeout(ctx, feedTimeout)
	msgs := []string{}
	if err := c.fetchDisruption(fetch, ctx, consent); err != nil {
		msgs = append(msgs, err.Error())
	}
	if err := c.fetchStrategies(fetch, ctx, consent, now); err != nil {
		msgs = append(msgs, err.Error())
	}
	cancel()
	_ = c.putUnder(ctx, consent, stateFeedErr, strings.Join(msgs, "; "))
}

// fetchDisruption asks under fetch and stores under ctx, while consent holds.
func (c *Cloud) fetchDisruption(fetch, ctx context.Context, consent string) error {
	held := c.heldFeed(ctx, stateFeedDisruption)
	req, err := http.NewRequestWithContext(fetch, http.MethodGet, c.url()+"/v1/feed/disruption", nil)
	if err != nil {
		return fmt.Errorf("the disruption feed: %w", err)
	}
	if held.ETag != "" {
		req.Header.Set("If-None-Match", held.ETag)
	}
	res, err := c.http().Do(req)
	if err != nil {
		return fmt.Errorf("the disruption feed: %w", err)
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
		return fmt.Errorf("the disruption feed: the answer does not read: %w", err)
	}
	var d DisruptionFeed
	if err := c.verifyFeed(b.Payload, b.Sig, "disruption", &d); err != nil {
		return err
	}
	raw, _ := json.Marshal(heldFeed{Payload: b.Payload, Sig: b.Sig, ETag: res.Header.Get("ETag")})
	if err := c.putUnder(ctx, consent, stateFeedDisruption, string(raw)); err != nil {
		return fmt.Errorf("the disruption feed: not stored: %w", err)
	}
	return nil
}

// fetchStrategies asks under fetch and stores under ctx, while consent holds.
func (c *Cloud) fetchStrategies(fetch, ctx context.Context, consent string, now time.Time) error {
	k, err := c.key(ctx)
	if err != nil {
		return fmt.Errorf("the strategies feed: %w", err)
	}
	held := c.heldFeed(ctx, stateFeedStrategies)
	body, _ := json.Marshal(map[string]any{"ts": now.Unix(), "etag": held.ETag})
	var answer struct {
		New     bool   `json:"new"`
		ETag    string `json:"etag"`
		Payload string `json:"payload"`
		Sig     string `json:"sig"`
	}
	store := func(h heldFeed) error {
		raw, _ := json.Marshal(h)
		if err := c.putAllUnder(ctx, consent, [2]string{stateFeedStrategies, string(raw)}, [2]string{stateFeedStrategiesRev, revOf(string(raw))}); err != nil {
			return fmt.Errorf("the strategies feed: not stored: %w", err)
		}
		return nil
	}
	if err := c.post(fetch, k, "/v1/feed/strategies", body, FeedRequestContext, nil, &answer); err != nil {
		var se *sendError
		if errors.As(err, &se) && se.msg == "licensed_only" {
			// A free install: the feed is not for it; what it held goes.
			return store(heldFeed{LicensedOnly: true})
		}
		if errors.As(err, &se) && se.msg == "contribute_first" {
			return errors.New("the strategies feed goes to contributors: no batch of this install reached the cloud in the last 72 hours")
		}
		return fmt.Errorf("the strategies feed: %w", err)
	}
	if !answer.New {
		return nil
	}
	var s StrategiesFeed
	if err := c.verifyFeed(answer.Payload, answer.Sig, "strategies", &s); err != nil {
		return err
	}
	return store(heldFeed{Payload: answer.Payload, Sig: answer.Sig, ETag: answer.ETag})
}

// feedTimeout is how long one check's two fetches may take together.
var feedTimeout = 30 * time.Second

// PriorMaxAge is how long after the start of the day it reads a strategies
// feed still places paths: the feed of the day before is a day to two days
// old when it is fresh, and the cloud keeps an older day's when the days
// since folded to nothing. Past this, what it says is history.
const PriorMaxAge = 4 * 24 * time.Hour

// revOf is the mark a stored feed is known by (stateFeedStrategiesRev).
func revOf(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:16])
}

// strategies is the strategies feed held, verified. The verified feed is
// kept until the mark stored beside the feed changes, so the order hints,
// which ask on every compute, read that mark alone: they do not load the
// feed, check its signature and decode it each time. A feed stored before
// the mark was kept has none: it is loaded and marked here by its bytes,
// until the next one stored brings its own.
func (c *Cloud) strategies(ctx context.Context) *StrategiesFeed {
	held := func(rev string) (*StrategiesFeed, bool) {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.prior, rev == c.priorRev
	}
	rev := c.state(ctx, stateFeedStrategiesRev)
	if rev != "" {
		if f, ok := held(rev); ok {
			return f
		}
	}
	raw := c.state(ctx, stateFeedStrategies)
	if rev == "" {
		rev = revOf(raw)
		if f, ok := held(rev); ok {
			return f
		}
	}
	var f *StrategiesFeed
	var h heldFeed
	if raw != "" && json.Unmarshal([]byte(raw), &h) == nil && h.Payload != "" {
		var st StrategiesFeed
		if c.verifyFeed(h.Payload, h.Sig, "strategies", &st) == nil {
			f = &st
		}
	}
	c.mu.Lock()
	c.priorRev, c.prior = rev, f
	c.mu.Unlock()
	return f
}

// Prior is the strategies feed as the order hints read it: per client
// network, per strategy, a score in [0, 1] — works high, blocked low —
// for paths Insight has too little of its own data on. A feed whose day is
// more than PriorMaxAge old places nothing, and a status this Insight does
// not know says nothing of its cell.
func (c *Cloud) Prior(ctx context.Context) map[uint32]map[string]float64 {
	if !c.On(ctx) {
		return nil
	}
	f := c.strategies(ctx)
	if f == nil || c.now().Unix()-f.Day > int64(PriorMaxAge/time.Second) {
		return nil
	}
	out := map[uint32]map[string]float64{}
	for _, country := range f.Countries {
		for _, cell := range country.Cells {
			score, known := priorScore(cell.Status)
			if !known {
				continue
			}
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

// priorScore is a status as an order score: below any path of Insight's
// own that works, above one of its own that is degraded (-1). A status
// that is none of the feed's three has no score: Prior leaves its cell out.
func priorScore(status string) (float64, bool) {
	switch status {
	case "works":
		return 0.8, true
	case "degraded":
		return 0.4, true
	case "blocked":
		return 0.05, true
	default:
		return 0, false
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
