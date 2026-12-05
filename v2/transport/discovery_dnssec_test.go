/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * Discovery and the DNSSEC verdict on what it reads (tdns-mp #260), through a
 * real resolver whose cache holds the peer's records: the verdict and the
 * expiry of each RRset reach the peer's status, a refusal for want of
 * validation is told apart from missing records, and a peer whose data stops
 * validating goes back to NEEDED.
 */
package transport

import (
	"context"
	"errors"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
	"github.com/johanix/tdns/v2/cache"
	"github.com/johanix/tdns/v2/core"
	imrcore "github.com/johanix/tdns/v2/imr"
	"github.com/miekg/dns"
)

const dnssecPeer = "agent.example."

// cachedPeerImr is a resolver whose cache holds the API records of
// dnssecPeer, each with the verdict state and the TTL ttl: the URI, the SVCB
// with an address hint, and a usable TLSA. Nothing is asked of the network:
// every lookup is a cache hit.
func cachedPeerImr(t *testing.T, require bool, state cache.ValidationState, ttl uint32) *Imr {
	t.Helper()
	imr := &tdns.Imr{Imr: &imrcore.Imr{
		Cache:                   cache.NewRRsetCache(log.New(os.Stderr, "test ", log.LstdFlags), false, false),
		RequireDnssecValidation: require,
	}}
	for _, s := range []string{
		"_https._tcp." + dnssecPeer + " IN URI 10 1 \"https://api.agent.example.:8443/api\"",
		"api." + dnssecPeer + " IN SVCB 1 . ipv4hint=192.0.2.10",
		"_8443._tcp.api." + dnssecPeer + " IN TLSA 3 1 1 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	} {
		cacheAnswer(t, imr, s, state, ttl)
	}
	return &Imr{Imr: imr}
}

// cacheAnswer stores the record s in imr's cache as an answer with the
// verdict state and the TTL ttl, replacing what is there.
func cacheAnswer(t *testing.T, imr *tdns.Imr, s string, state cache.ValidationState, ttl uint32) {
	t.Helper()
	rr, err := dns.NewRR(s)
	if err != nil {
		t.Fatalf("NewRR(%q): %v", s, err)
	}
	rr.Header().Ttl = ttl
	h := rr.Header()
	imr.Cache.Set(h.Name, h.Rrtype, &cache.CachedRRset{
		Name: h.Name, RRtype: h.Rrtype,
		RRset:   &core.RRset{Name: h.Name, Class: dns.ClassINET, RRtype: h.Rrtype, RRs: []dns.RR{rr}},
		Context: cache.ContextAnswer, State: state, Transport: core.TransportDo53,
	})
}

// cacheDenial stores an NXDOMAIN for <name, qtype> with the verdict state.
func cacheDenial(t *testing.T, imr *tdns.Imr, name string, qtype uint16, state cache.ValidationState) {
	t.Helper()
	soa, err := dns.NewRR("example. 300 IN SOA ns.example. hostmaster.example. 1 3600 600 86400 300")
	if err != nil {
		t.Fatal(err)
	}
	imr.Cache.Set(name, qtype, &cache.CachedRRset{
		Name: name, RRtype: qtype, Rcode: uint8(dns.RcodeNameError),
		RRset:   &core.RRset{Name: "example.", Class: dns.ClassINET, RRtype: dns.TypeSOA, RRs: []dns.RR{soa}},
		Context: cache.ContextNXDOMAIN, State: state, Transport: core.TransportDo53,
	})
}

// apiManager is a manager that discovers over the API mechanism only, with
// imr, and already knows dnssecPeer (as the application's DiscoverPeer
// makes it known before discovery runs).
func apiManager(imr *Imr) (*TransportManager, *Peer) {
	tm := &TransportManager{PeerRegistry: NewPeerRegistry(), GetImr: func() *Imr { return imr }}
	tm.SetSupportedMechanisms([]string{"api"})
	return tm, tm.PeerRegistry.GetOrCreate(dnssecPeer)
}

func discoverWithin(t *testing.T, tm *TransportManager) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return tm.DiscoverAndRegisterPeer(ctx, dnssecPeer)
}

// A secure chain: the peer is usable, its status says secure, and it expires
// when the shortest-lived RRset does.
func TestDiscoverySecureChainReachesThePeer(t *testing.T) {
	imr := cachedPeerImr(t, true, cache.ValidationStateSecure, 600)
	cacheAnswer(t, imr.Imr, "api."+dnssecPeer+" IN SVCB 1 . ipv4hint=192.0.2.10", cache.ValidationStateSecure, 120)
	tm, peer := apiManager(imr)
	if err := discoverWithin(t, tm); err != nil {
		t.Fatalf("discovery: %v", err)
	}
	if st, _ := peer.MechanismRawState("API"); st != PeerStateKnown {
		t.Fatalf("API state %v, want KNOWN", st)
	}
	s := peer.DiscoveryStatus()
	if s.At.IsZero() || s.Failure != FailureNone {
		t.Fatalf("status %+v: want a successful discovery", s)
	}
	if c := s.MechanismChain("API"); c != ChainSecure {
		t.Errorf("API chain %v, want secure", c)
	}
	if r := s.MechanismReason("API"); r != "" {
		t.Errorf("reason %q, want none for a secure chain", r)
	}
	if len(s.Lookups) != 3 {
		t.Errorf("%d lookups, want 3 (URI, SVCB, TLSA): %+v", len(s.Lookups), s.Lookups)
	}
	if d := time.Until(s.Expires); d < 110*time.Second || d > 125*time.Second {
		t.Errorf("expires in %v, want about 120s (the SVCB's TTL)", d)
	}
}

// The case of #260: validation required, records served but not validated.
// The peer stays NEEDED, and its status and the error say why, not that the
// records are missing.
func TestDiscoveryRefusedForWantOfValidationSaysSo(t *testing.T) {
	imr := cachedPeerImr(t, true, cache.ValidationStateInsecure, 600)
	tm, peer := apiManager(imr)
	err := discoverWithin(t, tm)
	var de *DiscoveryError
	if !errors.As(err, &de) {
		t.Fatalf("err %v: want a *DiscoveryError", err)
	}
	if de.Failure() != FailureNotValidated {
		t.Errorf("failure %v, want %v", de.Failure(), FailureNotValidated)
	}
	const want = "URI at _https._tcp.agent.example.: answer insecure, DNSSEC validation required"
	if !strings.Contains(err.Error(), want) {
		t.Errorf("error %q does not say %q", err, want)
	}
	if st, _ := peer.MechanismRawState("API"); st != PeerStateNeeded {
		t.Errorf("API state %v, want NEEDED", st)
	}
	s := peer.DiscoveryStatus()
	if s.Failure != FailureNotValidated || s.MechanismChain("API") != ChainInsecure {
		t.Errorf("status failure %v chain %v, want not validated / insecure", s.Failure, s.MechanismChain("API"))
	}
	if r := s.MechanismReason("API"); r != want {
		t.Errorf("reason %q, want %q", r, want)
	}
}

// Validation not enforced: the same records are used, and the status says
// the chain is not secure, and that they were taken anyway.
func TestDiscoveryWithValidationOffMarksTheChain(t *testing.T) {
	for _, tc := range []struct {
		state cache.ValidationState
		want  ChainStatus
	}{
		{cache.ValidationStateInsecure, ChainInsecure},
		{cache.ValidationStateIndeterminate, ChainInsecure},
		{cache.ValidationStateBogus, ChainBogus},
	} {
		t.Run(tc.want.String()+"/"+cache.ValidationStateToString[tc.state], func(t *testing.T) {
			imr := cachedPeerImr(t, false, tc.state, 600)
			tm, peer := apiManager(imr)
			if err := discoverWithin(t, tm); err != nil {
				t.Fatalf("discovery: %v", err)
			}
			if st, _ := peer.MechanismRawState("API"); st != PeerStateKnown {
				t.Fatalf("API state %v, want KNOWN", st)
			}
			s := peer.DiscoveryStatus()
			if c := s.MechanismChain("API"); c != tc.want {
				t.Errorf("API chain %v, want %v", c, tc.want)
			}
			if r := s.MechanismReason("API"); !strings.Contains(r, "accepted as DNSSEC validation is not enforced") {
				t.Errorf("reason %q: want it to say the data was taken with validation off", r)
			}
		})
	}
}

// A denial that was not validated is no proof the records are missing: with
// validation required it is refused, and says so.
func TestDiscoveryRefusesADenialThatIsNotValidated(t *testing.T) {
	imr := cachedPeerImr(t, true, cache.ValidationStateSecure, 600)
	cacheDenial(t, imr.Imr, "_https._tcp."+dnssecPeer, dns.TypeURI, cache.ValidationStateInsecure)
	tm, _ := apiManager(imr)
	err := discoverWithin(t, tm)
	var de *DiscoveryError
	if !errors.As(err, &de) || de.Failure() != FailureNotValidated {
		t.Fatalf("err %v: want a refusal for want of validation", err)
	}
	if !strings.Contains(err.Error(), "denial insecure, DNSSEC validation required") {
		t.Errorf("error %q does not name the denial", err)
	}

	// A validated denial is a plain "no records".
	cacheDenial(t, imr.Imr, "_https._tcp."+dnssecPeer, dns.TypeURI, cache.ValidationStateSecure)
	err = discoverWithin(t, tm)
	if !errors.As(err, &de) || de.Failure() != FailureNoRecords {
		t.Fatalf("err %v: want no records", err)
	}
}

// A peer in use whose data no longer validates, once it is looked up again,
// goes back to NEEDED, and the peer with it.
func TestAPeerWhoseChainBreaksGoesBackToNeeded(t *testing.T) {
	imr := cachedPeerImr(t, true, cache.ValidationStateSecure, 600)
	tm, peer := apiManager(imr)
	if err := discoverWithin(t, tm); err != nil {
		t.Fatalf("discovery: %v", err)
	}
	peer.SetMechanismState("API", PeerStateOperational, "hello")
	peer.SetState(PeerStateOperational, "hello")

	// The chain breaks: the same records, no longer validated.
	cacheAnswer(t, imr.Imr, "api."+dnssecPeer+" IN SVCB 1 . ipv4hint=192.0.2.10", cache.ValidationStateInsecure, 600)
	if err := discoverWithin(t, tm); err != nil {
		t.Fatalf("second discovery: %v (the URI still validates, so it registers)", err)
	}
	if st, _ := peer.MechanismRawState("API"); st != PeerStateNeeded {
		t.Errorf("API state %v, want NEEDED", st)
	}
	if st := peer.EffectiveState(); st != PeerStateNeeded {
		t.Errorf("effective state %v, want NEEDED", st)
	}
	if ci := peer.MechanismContactInfo("API"); ci != "partial" {
		t.Errorf("contact info %q, want partial", ci)
	}
	if r := peer.DiscoveryStatus().MechanismReason("API"); !strings.Contains(r, "SVCB at api.agent.example.: answer insecure") {
		t.Errorf("reason %q: want the SVCB named", r)
	}

	// The URI too: nothing registers, and the peer stays NEEDED.
	cacheAnswer(t, imr.Imr, "_https._tcp."+dnssecPeer+" IN URI 10 1 \"https://api.agent.example.:8443/api\"", cache.ValidationStateBogus, 600)
	if err := discoverWithin(t, tm); err == nil {
		t.Fatal("discovery with a bogus URI: no error")
	}
	if c := peer.DiscoveryStatus().MechanismChain("API"); c != ChainBogus {
		t.Errorf("chain %v, want bogus", c)
	}
}

// The refresh loop looks a peer up again once its data has expired, and
// only then.
func TestRefreshLooksAPeerUpAgainWhenItsDataExpires(t *testing.T) {
	imr := cachedPeerImr(t, true, cache.ValidationStateSecure, 600)
	tm, peer := apiManager(imr)
	if err := discoverWithin(t, tm); err != nil {
		t.Fatalf("discovery: %v", err)
	}
	ctx := context.Background()
	if n := tm.refreshExpiredDiscoveries(ctx, time.Now()); n != 0 {
		t.Fatalf("refreshed %d peers right after discovery, want 0", n)
	}
	first := peer.DiscoveryStatus()
	if n := tm.refreshExpiredDiscoveries(ctx, first.Expires.Add(time.Second)); n != 1 {
		t.Fatalf("refreshed %d peers after expiry, want 1", n)
	}
	if again := peer.DiscoveryStatus(); !again.At.After(first.At) {
		t.Errorf("status At %v, want later than %v", again.At, first.At)
	}

	// A peer never discovered is not the loop's.
	tm.PeerRegistry.GetOrCreate("other.example.")
	if n := tm.refreshExpiredDiscoveries(ctx, time.Now().Add(48*time.Hour)); n != 1 {
		t.Errorf("refreshed %d peers, want only the discovered one", n)
	}
}

func TestDiscoveryStatusDue(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name string
		s    DiscoveryStatus
		want bool
	}{
		{"never discovered", DiscoveryStatus{}, false},
		{"just discovered, expired", DiscoveryStatus{At: now.Add(-10 * time.Second), Expires: now.Add(-time.Second)}, false},
		{"expired", DiscoveryStatus{At: now.Add(-10 * time.Minute), Expires: now.Add(-time.Second)}, true},
		{"not expired", DiscoveryStatus{At: now.Add(-10 * time.Minute), Expires: now.Add(time.Minute)}, false},
		{"failed", DiscoveryStatus{At: now.Add(-2 * time.Minute), Expires: now.Add(time.Hour), Failure: FailureUnreachable}, true},
		{"expiry unknown, recent", DiscoveryStatus{At: now.Add(-10 * time.Minute)}, false},
		{"expiry unknown, old", DiscoveryStatus{At: now.Add(-2 * time.Hour)}, true},
	} {
		if got := tc.s.due(now); got != tc.want {
			t.Errorf("%s: due %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestChainOf(t *testing.T) {
	rrs := &core.RRset{RRs: []dns.RR{&dns.A{}}}
	for _, tc := range []struct {
		name string
		resp *tdns.ImrResponse
		want ChainStatus
	}{
		{"nil", nil, ChainUnknown},
		{"validated", &tdns.ImrResponse{Validated: true, RRset: rrs}, ChainSecure},
		{"secure", &tdns.ImrResponse{ValidationState: cache.ValidationStateSecure, RRset: rrs}, ChainSecure},
		{"insecure", &tdns.ImrResponse{ValidationState: cache.ValidationStateInsecure, RRset: rrs}, ChainInsecure},
		{"indeterminate", &tdns.ImrResponse{ValidationState: cache.ValidationStateIndeterminate, RRset: rrs}, ChainInsecure},
		{"none", &tdns.ImrResponse{ValidationState: cache.ValidationStateNone, RRset: rrs}, ChainInsecure},
		{"bogus", &tdns.ImrResponse{ValidationState: cache.ValidationStateBogus, RRset: rrs}, ChainBogus},
		{"records, no verdict", &tdns.ImrResponse{RRset: rrs}, ChainInsecure},
		{"denial, no verdict", &tdns.ImrResponse{Denial: cache.ContextNXDOMAIN}, ChainUnknown},
	} {
		if got := chainOf(tc.resp); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestFailureOf(t *testing.T) {
	for _, tc := range []struct {
		err  error
		msg  string
		want DiscoveryFailure
	}{
		{context.DeadlineExceeded, "", FailureUnreachable},
		{nil, `Failed to resolve query "x.", URI, using any nameserver address`, FailureUnreachable},
		{errors.New("no Answers found from any auth server for x."), "", FailureUnreachable},
		{errors.New("max iterations reached, giving up"), "", FailureQuery},
		{nil, "Error finding the zone cut", FailureQuery},
	} {
		if got := failureOf(tc.err, tc.msg); got != tc.want {
			t.Errorf("failureOf(%v, %q) = %v, want %v", tc.err, tc.msg, got, tc.want)
		}
	}
}

// The reason names the failure that tells most, and a missing optional
// record only when there is nothing else to say.
func TestMechanismReasonPrefersTheTellingFailure(t *testing.T) {
	s := DiscoveryStatus{Lookups: []DiscoveryLookup{
		{Mechanism: "DNS", Type: "URI", Owner: "_dns._tcp.x.", Failure: FailureNoRecords, Detail: "no such name"},
		{Mechanism: "API", Type: "URI", Owner: "_https._tcp.x.", Chain: ChainInsecure, Detail: "answer insecure, accepted as DNSSEC validation is not enforced"},
		{Mechanism: "API", Type: "SVCB", Owner: "api.x.", Chain: ChainBogus, Failure: FailureNotValidated, Detail: "answer bogus, DNSSEC validation required"},
	}}
	if r := s.MechanismReason("API"); r != "SVCB at api.x.: answer bogus, DNSSEC validation required" {
		t.Errorf("API reason %q", r)
	}
	if r := s.MechanismReason("DNS"); r != "URI at _dns._tcp.x.: no such name" {
		t.Errorf("DNS reason %q", r)
	}
	if c := s.Chain(); c != ChainBogus {
		t.Errorf("chain %v, want bogus", c)
	}
}

// A TLSA answer the checker reads replaces the peer's TLSA lookup, so the
// status follows the TLSA as it is now; a peer discovery has not read is
// left alone.
func TestNoteLookupReplacesTheTLSA(t *testing.T) {
	p := NewPeer("x.")
	p.noteLookup(DiscoveryLookup{Mechanism: "API", Type: "TLSA", Chain: ChainBogus})
	if p.DiscoveryStatus().Chain() != ChainUnknown {
		t.Fatal("a lookup was noted on a peer never discovered")
	}
	p.setDiscoveryStatus(DiscoveryStatus{At: time.Now(), Lookups: []DiscoveryLookup{
		{Mechanism: "API", Type: "URI", Chain: ChainSecure},
		{Mechanism: "API", Type: "TLSA", Chain: ChainSecure},
	}})
	p.noteLookup(DiscoveryLookup{Mechanism: "API", Type: "TLSA", Chain: ChainBogus})
	s := p.DiscoveryStatus()
	if len(s.Lookups) != 2 || s.Chain() != ChainBogus {
		t.Errorf("lookups %+v: want the TLSA replaced, bogus", s.Lookups)
	}
}

func TestDemoteMechanism(t *testing.T) {
	p := NewPeer("x.")
	p.SetMechanismState("API", PeerStateOperational, "hello")
	p.SetMechanismState("DNS", PeerStateOperational, "hello")
	p.SetState(PeerStateOperational, "hello")

	if was, demoted := p.demoteMechanism("API", "refused"); !demoted || was != PeerStateOperational {
		t.Fatalf("demote API: was %v demoted %v", was, demoted)
	}
	if p.GetState() != PeerStateOperational {
		t.Errorf("peer state %v: DNS is still in use, want it kept", p.GetState())
	}
	p.demoteMechanism("DNS", "refused")
	if p.GetState() != PeerStateNeeded {
		t.Errorf("peer state %v, want NEEDED with no mechanism in use", p.GetState())
	}
	if _, demoted := p.demoteMechanism("DNS", "refused again"); demoted {
		t.Error("a NEEDED mechanism was demoted again")
	}
}

// The TLSA checker's refusal, with validation required, takes the mechanism
// out of use as a discovery refusal does: NEEDED, the set it held dropped
// (so it is not usable), the reason on the status; and the refused answer
// does not put off the peer's refresh.
func TestTheCheckersRefusalTakesTheMechanismOutOfUse(t *testing.T) {
	cert := otherCert(t)
	p := withTLSA(NewPeer("b.example."), cert)
	p.SetAPIEndpoint("https://api.b.example.:443/api")
	p.SetMechanismState("API", PeerStateOperational, "hello")
	now := time.Now()
	p.setDiscoveryStatus(DiscoveryStatus{At: now, Lookups: []DiscoveryLookup{
		{Mechanism: "API", Type: "URI", Owner: "_https._tcp.b.example.", Chain: ChainSecure, Expires: now.Add(10 * time.Minute)},
		{Mechanism: "API", Type: "TLSA", Owner: "_443._tcp.api.b.example.", Chain: ChainSecure, Expires: now.Add(5 * time.Minute)},
	}})
	before := p.DiscoveryStatus().Expires
	if !p.APIUsable() {
		t.Fatal("the peer is not usable over the API before the refusal")
	}

	c := NewTLSAChecker(nil)
	c.source = &fakeTLSA{strict: true, answers: []fakeAnswer{{ans: tlsaAnswer{
		Records: []*dns.TLSA{tlsaFor(cert)}, Chain: ChainInsecure, Expires: now.Add(time.Hour)}}}}
	if _, err := c.Refresh(context.Background(), p, "API"); !errors.Is(err, ErrTLSALookup) {
		t.Fatalf("Refresh: %v, want ErrTLSALookup", err)
	}
	if st, _ := p.MechanismRawState("API"); st != PeerStateNeeded {
		t.Errorf("API state %v, want NEEDED", st)
	}
	if p.HasMechanismTLSA("API") || p.APIUsable() {
		t.Error("the refused TLSA's mechanism is still usable: the set held from before was kept")
	}
	s := p.DiscoveryStatus()
	if c := s.MechanismChain("API"); c != ChainInsecure {
		t.Errorf("API chain %v, want insecure", c)
	}
	if r := s.MechanismReason("API"); !strings.Contains(r, "TLSA at _443._tcp.api.b.example.: answer insecure, DNSSEC validation required") {
		t.Errorf("reason %q", r)
	}
	if !s.Expires.Equal(before) {
		t.Errorf("the peer's expiry moved from %v to %v: a refused answer put off the refresh", before, s.Expires)
	}

	// With validation off the same answer is used, and marked.
	q := withTLSA(NewPeer("c.example."), cert)
	q.SetMechanismState("API", PeerStateOperational, "hello")
	q.setDiscoveryStatus(DiscoveryStatus{At: now, Lookups: []DiscoveryLookup{{Mechanism: "API", Type: "TLSA", Chain: ChainSecure}}})
	c.source = &fakeTLSA{answers: []fakeAnswer{{ans: tlsaAnswer{Records: []*dns.TLSA{tlsaFor(cert)}, Chain: ChainInsecure}}}}
	if _, err := c.Refresh(context.Background(), q, "API"); err != nil {
		t.Fatalf("Refresh with validation off: %v", err)
	}
	if st, _ := q.MechanismRawState("API"); st != PeerStateOperational || !q.HasMechanismTLSA("API") {
		t.Errorf("with validation off: state %v, TLSA held %v: want it in use", st, q.HasMechanismTLSA("API"))
	}
	if c := q.DiscoveryStatus().MechanismChain("API"); c != ChainInsecure {
		t.Errorf("with validation off: chain %v, want insecure (marked)", c)
	}
}

// Discovery that refuses a TLSA drops the set held from before, as the
// checker does, and the mechanism goes back to NEEDED for that reason, not as
// a withdrawal.
func TestADiscoveryThatRefusesTheTLSADropsIt(t *testing.T) {
	imr := cachedPeerImr(t, true, cache.ValidationStateSecure, 600)
	tm, peer := apiManager(imr)
	if err := discoverWithin(t, tm); err != nil {
		t.Fatalf("discovery: %v", err)
	}
	peer.SetMechanismState("API", PeerStateOperational, "hello")
	tm.APITransport, tm.DNSTransport = &APITransport{}, &DNSTransport{}
	cacheAnswer(t, imr.Imr, "_8443._tcp.api."+dnssecPeer+" IN TLSA 3 1 1 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", cache.ValidationStateInsecure, 600)
	if err := discoverWithin(t, tm); err != nil {
		t.Fatalf("second discovery: %v", err)
	}
	if st, _ := peer.MechanismRawState("API"); st != PeerStateNeeded {
		t.Errorf("API state %v, want NEEDED", st)
	}
	if peer.HasMechanismTLSA("API") {
		t.Error("the TLSA set held from before was kept")
	}
	// The URI and the SVCB validated, the TLSA did not: registration must not
	// write the refused mechanism's endpoint or address back.
	if ep, a := peer.GetAPIEndpoint(), peer.DNSCarrierAddress(); ep != "" || a != nil {
		t.Errorf("endpoint %q, DNSCarrierAddress %+v: written back for the refused mechanism", ep, a)
	}
	if tr := tm.SelectTransport(peer); tr != nil {
		t.Errorf("SelectTransport chose %s after the TLSA was refused", tr.Name())
	}
	if r := peer.DiscoveryStatus().MechanismReason("API"); !strings.Contains(r, "TLSA at") || !strings.Contains(r, "DNSSEC validation required") {
		t.Errorf("reason %q: want the refused TLSA", r)
	}
}

// A lookup that cannot run says nothing about the data, which stays in use:
// the verdict and the expiry of the lookup before it stay, and when the
// whole discovery cannot run, the lookups it did not get to stay too.
func TestALookupThatCannotRunKeepsTheVerdict(t *testing.T) {
	p := NewPeer("b.example.")
	exp := time.Now().Add(-time.Minute)
	p.setDiscoveryStatus(DiscoveryStatus{At: time.Now().Add(-time.Hour), Lookups: []DiscoveryLookup{
		{Mechanism: "API", Type: "URI", Chain: ChainInsecure, Expires: exp},
		{Mechanism: "API", Type: "TLSA", Chain: ChainBogus, Expires: exp},
	}})
	p.setDiscoveryStatus(DiscoveryStatus{At: time.Now(), Failure: FailureUnreachable, Reason: "unreachable",
		Lookups: []DiscoveryLookup{{Mechanism: "API", Type: "URI", Failure: FailureUnreachable, Detail: "query failed: i/o timeout"}}})
	s := p.DiscoveryStatus()
	if len(s.Lookups) != 2 || s.MechanismChain("API") != ChainBogus {
		t.Fatalf("lookups %+v: want both kept, the chain still bogus", s.Lookups)
	}
	if u, _ := findLookup(s.Lookups, "API", "URI"); u.Chain != ChainInsecure || !u.Expires.Equal(exp) || u.Failure != FailureUnreachable {
		t.Errorf("the URI lookup %+v: want the failure, with the verdict and expiry from before", u)
	}
	if !s.due(time.Now().Add(2 * time.Minute)) {
		t.Error("a peer whose last discovery could not run is not asked for again")
	}

	// A refusal is an answer: it replaces what was there.
	p.setDiscoveryStatus(DiscoveryStatus{At: time.Now(), Failure: FailureNotValidated, Lookups: []DiscoveryLookup{
		{Mechanism: "API", Type: "URI", Chain: ChainInsecure, Failure: FailureNotValidated}}})
	if s := p.DiscoveryStatus(); len(s.Lookups) != 1 {
		t.Errorf("after a refusal: lookups %+v, want only the refusal", s.Lookups)
	}
}

func TestMechanismExpires(t *testing.T) {
	t1, t2 := time.Now().Add(time.Minute), time.Now().Add(time.Hour)
	s := DiscoveryStatus{Lookups: []DiscoveryLookup{
		{Mechanism: "API", Type: "URI", Expires: t2},
		{Mechanism: "API", Type: "TLSA", Expires: t1},
		{Mechanism: "DNS", Type: "URI", Expires: t2},
		{Mechanism: "DNS", Type: "JWK"},
	}}
	s.summarize()
	if !s.MechanismExpires("API").Equal(t1) || !s.MechanismExpires("DNS").Equal(t2) || !s.Expires.Equal(t1) {
		t.Errorf("API %v DNS %v peer %v: want %v %v %v", s.MechanismExpires("API"), s.MechanismExpires("DNS"), s.Expires, t1, t2, t1)
	}
	if !s.MechanismExpires("none").IsZero() {
		t.Error("a mechanism with no lookups has an expiry")
	}
}

// An ERROR left from a failed discovery before the peer was found does not
// stand in for it later: a successful discovery clears it, and when the
// peer's mechanisms are refused the peer is NEEDED, not ERROR (seen on the
// rig, run260b: the gossip cell read ERROR(-) where peer list read NEEDED(-)).
func TestAStaleErrorDoesNotStandInForThePeer(t *testing.T) {
	imr := cachedPeerImr(t, true, cache.ValidationStateSecure, 600)
	tm, peer := apiManager(imr)
	peer.SetState(PeerStateError, "an early discovery failed")
	if err := discoverWithin(t, tm); err != nil {
		t.Fatalf("discovery: %v", err)
	}
	if st := peer.GetState(); st != PeerStateKnown {
		t.Errorf("after a successful discovery the peer's state is %v, want KNOWN", st)
	}
	peer.SetMechanismState("API", PeerStateOperational, "hello")
	peer.SetState(PeerStateError, "an early discovery failed, again")
	cacheAnswer(t, imr.Imr, "_https._tcp."+dnssecPeer+" IN URI 10 1 \"https://api.agent.example.:8443/api\"", cache.ValidationStateInsecure, 600)
	_ = discoverWithin(t, tm)
	if st := peer.EffectiveState(); st != PeerStateNeeded {
		t.Errorf("refused, the peer reads %v, want NEEDED", st)
	}
}

// A registration that fails further down still takes a refused mechanism
// out of use, and its status says it failed, so the refresh asks again
// (CodeRabbit on #37: the demotion came after the early returns).
func TestARefusedMechanismIsDemotedWhenTheRegistrationFails(t *testing.T) {
	tm := &TransportManager{PeerRegistry: NewPeerRegistry()}
	p := tm.PeerRegistry.GetOrCreate("b.example.")
	p.SetMechanismState("API", PeerStateOperational, "hello")
	// The refused API mechanism's data is not written, so the failure comes
	// from the other mechanism: an invalid DNS URI.
	err := tm.RegisterDiscoveredPeer(&DiscoveryResult{
		Identity: "b.example.",
		APIUri:   "https://api.b.example.:8443/api",
		DNSUri:   "dns://dns.b.example.:%zz",
		Lookups: []DiscoveryLookup{{Mechanism: "API", Type: "SVCB", Owner: "api.b.example.",
			Chain: ChainInsecure, Failure: FailureNotValidated, Detail: "answer insecure, DNSSEC validation required"}},
	})
	if err == nil {
		t.Fatal("a registration with an invalid URI did not fail")
	}
	if st, _ := p.MechanismRawState("API"); st != PeerStateNeeded {
		t.Errorf("API state %v, want NEEDED: the refusal is to take it out of use whatever else fails", st)
	}
	s := p.DiscoveryStatus()
	if s.Failure == FailureNone || !strings.Contains(s.Reason, "invalid DNS URI") {
		t.Errorf("status failure %v reason %q: want the registration's failure", s.Failure, s.Reason)
	}
}

// The refresh at expiry finds the chain broken: the mechanism it refuses
// can be selected no longer. Its endpoint and address are gone, not only its
// state, so no send path (SelectTransport, which reads no state) reaches the
// peer on the data it held (CodeRabbit on tdns-mp #263).
func TestARefusedMechanismCannotBeSelected(t *testing.T) {
	imr := cachedPeerImr(t, true, cache.ValidationStateSecure, 600)
	tm, peer := apiManager(imr)
	tm.APITransport = &APITransport{}
	if err := discoverWithin(t, tm); err != nil {
		t.Fatalf("discovery: %v", err)
	}
	peer.SetMechanismState("API", PeerStateOperational, "hello")
	if !peer.APIUsable() || tm.SelectTransport(peer) == nil {
		t.Fatal("after a secure discovery the API mechanism is not usable")
	}
	// The DNS carrier is there too, as in an agent. It has nothing to dial
	// for a peer that offers only the API, before the refusal or after.
	tm.DNSTransport = &DNSTransport{}

	cacheAnswer(t, imr.Imr, "_https._tcp."+dnssecPeer+" IN URI 10 1 \"https://api.agent.example.:8443/api\"", cache.ValidationStateInsecure, 600)
	expired := peer.DiscoveryStatus().Expires.Add(time.Second)
	if n := tm.refreshExpiredDiscoveries(context.Background(), expired); n != 1 {
		t.Fatalf("refreshed %d peers after expiry, want 1", n)
	}
	if st, _ := peer.MechanismRawState("API"); st != PeerStateNeeded {
		t.Errorf("API state %v, want NEEDED", st)
	}
	if ep := peer.GetAPIEndpoint(); ep != "" {
		t.Errorf("API endpoint %q kept after the refusal", ep)
	}
	if a := peer.MechanismAddress("API"); a != nil {
		t.Errorf("API address %+v kept after the refusal", a)
	}
	if peer.APIUsable() || peer.HasMechanism("API") {
		t.Error("the refused API mechanism is still usable")
	}
	if a := peer.DNSCarrierAddress(); a != nil {
		t.Errorf("DNSCarrierAddress %+v: the refused API's address is there for the DNS carrier", a)
	}
	if tr := tm.SelectTransport(peer); tr != nil {
		t.Errorf("SelectTransport chose %s for a peer whose only mechanism was refused", tr.Name())
	}
}

// Refusing DNS takes the address the DNS carrier dials (DNSCarrierAddress:
// the relocated one, then DNSCarrierAddr) and the mechanism's own; API's
// endpoint and address stay. Refusing API takes its endpoint and address.
func TestDemotingAMechanismDropsOnlyItsAddresses(t *testing.T) {
	tm := &TransportManager{PeerRegistry: NewPeerRegistry(), APITransport: &APITransport{}, DNSTransport: &DNSTransport{}}
	peer := tm.PeerRegistry.GetOrCreate(dnssecPeer)
	apiAddr := &Address{Host: "192.0.2.10", Port: 8443, Transport: "https"}
	dnsAddr := &Address{Host: "192.0.2.20", Port: 53, Transport: "udp"}
	setDNSCarrier(t, peer, dnsAddr)
	setOperational(t, peer, &Address{Host: "198.51.100.20", Port: 53, Transport: "udp"})
	peer.SetMechanismAddress("API", apiAddr)
	peer.SetMechanismAddress("DNS", dnsAddr)
	peer.SetAPIEndpoint("https://api.agent.example.:8443/api")
	peer.SetMechanismState("API", PeerStateOperational, "hello")
	peer.SetMechanismState("DNS", PeerStateOperational, "hello")

	peer.demoteMechanism("DNS", "SVCB at dns.agent.example.: answer insecure")
	if a := peer.DNSCarrierAddress(); a != nil {
		t.Errorf("DNSCarrierAddress %+v after DNS was refused, want none", a)
	}
	if peer.HasMechanism("DNS") {
		t.Error("the refused DNS mechanism is still there")
	}
	if peer.GetAPIEndpoint() == "" || peer.MechanismAddress("API") != apiAddr {
		t.Error("refusing DNS took API's endpoint or address")
	}
	if st, _ := peer.MechanismRawState("API"); st != PeerStateOperational {
		t.Errorf("API state %v after DNS was refused, want OPERATIONAL", st)
	}

	peer.demoteMechanism("API", "URI at _https._tcp.agent.example.: answer insecure")
	if peer.GetAPIEndpoint() != "" || peer.MechanismAddress("API") != nil || peer.HasMechanism("API") {
		t.Error("the refused API mechanism keeps its endpoint or address")
	}
	if tr := tm.SelectTransport(peer); tr != nil {
		t.Errorf("SelectTransport chose %s with both mechanisms refused", tr.Name())
	}
}

// A DNS mechanism whose URI and SVCB are there, but whose key lookup was
// refused for want of validation: registration demotes it and does not
// write its address back, so the DNS carrier has nothing to dial.
func TestARegistrationWritesNoRefusedDNSAddressBack(t *testing.T) {
	tm := &TransportManager{PeerRegistry: NewPeerRegistry(), DNSTransport: &DNSTransport{}}
	peer := tm.PeerRegistry.GetOrCreate(dnssecPeer)
	old := &Address{Host: "192.0.2.20", Port: 53, Transport: "udp"}
	setDNSCarrier(t, peer, old)
	peer.SetMechanismAddress("DNS", old)
	peer.SetMechanismState("DNS", PeerStateOperational, "hello")
	if tr := tm.SelectTransport(peer); tr == nil {
		t.Fatal("before the refusal the DNS mechanism is not usable")
	}

	err := tm.RegisterDiscoveredPeer(&DiscoveryResult{
		Identity:     dnssecPeer,
		DNSUri:       "dns://dns.agent.example.:53",
		DNSAddresses: []string{"192.0.2.20"},
		Lookups: []DiscoveryLookup{
			{Mechanism: "DNS", Type: "URI", Owner: "_dns._tcp." + dnssecPeer, Chain: ChainSecure},
			{Mechanism: "DNS", Type: "SVCB", Owner: "dns." + dnssecPeer, Chain: ChainSecure},
			{Mechanism: "DNS", Type: "JWK", Owner: dnssecPeer, Chain: ChainInsecure,
				Failure: FailureNotValidated, Detail: "answer insecure, DNSSEC validation required"},
		},
	})
	t.Logf("registration: %v", err)
	if st, _ := peer.MechanismRawState("DNS"); st != PeerStateNeeded {
		t.Errorf("DNS state %v, want NEEDED", st)
	}
	if a := peer.DNSCarrierAddress(); a != nil {
		t.Errorf("DNSCarrierAddress %+v written back for the refused DNS mechanism", a)
	}
	if peer.HasMechanism("DNS") {
		t.Error("the refused DNS mechanism is still there")
	}
	if tr := tm.SelectTransport(peer); tr != nil {
		t.Errorf("SelectTransport chose %s for the refused DNS mechanism", tr.Name())
	}
}

// An API mechanism that is not usable yet (no TLSA) is no address for the
// DNS carrier: with DNS refused, nothing is selected, where the HTTPS
// address in the DNS carrier's slot had it send there (CodeRabbit on #39).
// A usable API mechanism on a peer with no DNS address is no address for
// the DNS carrier either: the peer is Addressable, and gets API even when
// it prefers DNS.
func TestAnUnusableAPIIsNoAddressForTheDNSCarrier(t *testing.T) {
	tm := &TransportManager{PeerRegistry: NewPeerRegistry(), APITransport: &APITransport{}, DNSTransport: &DNSTransport{}}
	peer := tm.PeerRegistry.GetOrCreate(dnssecPeer)
	err := tm.RegisterDiscoveredPeer(&DiscoveryResult{
		Identity:     dnssecPeer,
		APIUri:       "https://api.agent.example.:8443/api",
		APIAddresses: []string{"192.0.2.10"},
		DNSUri:       "dns://dns.agent.example.:53",
		DNSAddresses: []string{"192.0.2.20"},
		Lookups: []DiscoveryLookup{
			{Mechanism: "DNS", Type: "JWK", Owner: dnssecPeer, Chain: ChainInsecure,
				Failure: FailureNotValidated, Detail: "answer insecure, DNSSEC validation required"},
		},
	})
	t.Logf("registration: %v", err)
	if a := peer.DNSCarrierAddress(); a != nil {
		t.Errorf("DNSCarrierAddress %+v: the unusable API's address is there for the DNS carrier", a)
	}
	if tr := tm.SelectTransport(peer); tr != nil {
		t.Errorf("SelectTransport chose %s with DNS refused and API not usable", tr.Name())
	}

	imr := cachedPeerImr(t, true, cache.ValidationStateSecure, 600)
	tm2, peer2 := apiManager(imr)
	if err := discoverWithin(t, tm2); err != nil {
		t.Fatalf("discovery: %v", err)
	}
	tm2.APITransport, tm2.DNSTransport = &APITransport{}, &DNSTransport{}
	peer2.SetPreferredTransport("DNS")
	if a := peer2.DNSCarrierAddress(); a != nil {
		t.Errorf("DNSCarrierAddress %+v: the usable API's address is there for the DNS carrier", a)
	}
	if !peer2.Addressable() {
		t.Error("a peer with a usable API is not Addressable")
	}
	if tr := tm2.SelectTransport(peer2); tr == nil || tr.Name() != "API" {
		t.Errorf("SelectTransport chose %v, want API", tr)
	}
}

// DNS refused, API usable, and a peer that prefers DNS: SelectTransport
// takes API. The API's address is not where the DNS carrier dials (CodeRabbit
// on #39 at a84ac32). The DNS URI itself
// refused comes as no URI, and is a refusal all the same (review of #39 at
// 4145d37).
func TestRefusedDNSWithAUsableAPISelectsAPI(t *testing.T) {
	t.Run("key lookup refused", func(t *testing.T) {
		refusedDNSWithUsableAPI(t, "dns://dns.agent.example.:53", []string{"192.0.2.20"},
			DiscoveryLookup{Mechanism: "DNS", Type: "JWK", Owner: dnssecPeer, Chain: ChainInsecure,
				Failure: FailureNotValidated, Detail: "answer insecure, DNSSEC validation required"})
	})
	t.Run("URI refused", func(t *testing.T) {
		refusedDNSWithUsableAPI(t, "", nil,
			DiscoveryLookup{Mechanism: "DNS", Type: "URI", Owner: "_dns._tcp." + dnssecPeer, Chain: ChainInsecure,
				Failure: FailureNotValidated, Detail: "answer insecure, DNSSEC validation required"})
	})
}

func refusedDNSWithUsableAPI(t *testing.T, dnsURI string, dnsAddrs []string, refusal DiscoveryLookup) {
	t.Helper()
	tm := &TransportManager{PeerRegistry: NewPeerRegistry(), APITransport: &APITransport{}, DNSTransport: &DNSTransport{}}
	peer := tm.PeerRegistry.GetOrCreate(dnssecPeer)
	tlsa, err := dns.NewRR("_8443._tcp.api." + dnssecPeer + " 600 IN TLSA 3 1 1 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	err = tm.RegisterDiscoveredPeer(&DiscoveryResult{
		Identity:     dnssecPeer,
		APIUri:       "https://api.agent.example.:8443/api",
		APIAddresses: []string{"192.0.2.10"},
		TLSA:         TLSASet{Owner: "_8443._tcp.api." + dnssecPeer, Records: []*dns.TLSA{tlsa.(*dns.TLSA)}, Validated: true},
		DNSUri:       dnsURI,
		DNSAddresses: dnsAddrs,
		Lookups:      []DiscoveryLookup{refusal},
	})
	if err != nil {
		t.Fatalf("registration: %v", err)
	}
	if !peer.APIUsable() {
		t.Fatal("the API mechanism is not usable")
	}
	// Registration prefers API when it is offered; the application may set
	// DNS (tdns-mp does for a peer that offers only DNS), and Send falls
	// back to DNS when HTTPS fails: neither may dial the API's address.
	peer.SetPreferredTransport("DNS")
	if a := peer.DNSCarrierAddress(); a != nil {
		t.Errorf("DNSCarrierAddress %+v: the API's address is where the DNS carrier dials it", a)
	}
	if tr := tm.SelectTransport(peer); tr == nil || tr.Name() != "API" {
		got := "nothing"
		if tr != nil {
			got = tr.Name()
		}
		t.Errorf("SelectTransport chose %s, want API", got)
	}
}

// A peer known from config has the address the DNS carrier dials and no
// DNS slot. Refusing its API takes the API's endpoint and slot, and leaves
// that address and a relocate: DNS was not refused (CodeRabbit on #39 at
// 5e9b84a).
func TestRefusingAPIKeepsAConfiguredCarrierAddress(t *testing.T) {
	tm := &TransportManager{PeerRegistry: NewPeerRegistry(), APITransport: &APITransport{}, DNSTransport: &DNSTransport{}}
	peer := tm.PeerRegistry.GetOrCreate(dnssecPeer)
	carrier := &Address{Host: "192.0.2.20", Port: 53, Transport: "udp"}
	relocated := &Address{Host: "198.51.100.20", Port: 53, Transport: "udp"}
	setDNSCarrier(t, peer, carrier)
	setOperational(t, peer, relocated)
	peer.SetMechanismAddress("API", &Address{Host: "192.0.2.10", Port: 8443, Transport: "https", Path: "/api"})
	peer.SetAPIEndpoint("https://api.agent.example.:8443/api")
	peer.SetMechanismState("API", PeerStateOperational, "hello")

	peer.demoteMechanism("API", "TLSA at _8443._tcp.api.agent.example.: answer insecure")
	if peer.GetAPIEndpoint() != "" || peer.MechanismAddress("API") != nil {
		t.Error("the refused API mechanism keeps its endpoint or address")
	}
	if a := peer.DNSCarrierAddress(); a != relocated {
		t.Errorf("DNSCarrierAddress %+v, want the relocated %+v: refusing API took the DNS carrier's", a, relocated)
	}
	if tr := tm.SelectTransport(peer); tr == nil || tr.Name() != "DNS" {
		got := "nothing"
		if tr != nil {
			got = tr.Name()
		}
		t.Errorf("SelectTransport chose %s, want DNS", got)
	}
}

// A peer that offers only the API, found by discovery, and a relocate it
// announces. Refusing API leaves a relocate to a DNS address: DNS was not
// refused. A relocate to the API's own address is an HTTPS one, which the
// setter refuses when it arrives, so refusing API never meets it.
func TestRefusingAPIKeepsTheRelocateOfAnAPIOnlyPeer(t *testing.T) {
	imr := cachedPeerImr(t, true, cache.ValidationStateSecure, 600)
	tm, peer := apiManager(imr)
	tm.APITransport, tm.DNSTransport = &APITransport{}, &DNSTransport{}
	if err := discoverWithin(t, tm); err != nil {
		t.Fatalf("discovery: %v", err)
	}
	peer.SetMechanismState("API", PeerStateOperational, "hello")
	api := peer.MechanismAddress("API")
	if api == nil || !peer.APIUsable() {
		t.Fatal("after a secure discovery the API mechanism is not usable")
	}

	toAPI := *api
	if err := peer.SetOperationalAddress(&toAPI); err == nil {
		t.Errorf("a relocate to the API's address %v was taken", toAPI)
	}
	if a := peer.DNSCarrierAddress(); a != nil {
		t.Fatalf("DNSCarrierAddress %+v after a refused relocate, want none", a)
	}
	relocated := &Address{Host: "198.51.100.20", Port: 53, Transport: "udp"}
	setOperational(t, peer, relocated)

	cacheAnswer(t, imr.Imr, "_https._tcp."+dnssecPeer+" IN URI 10 1 \"https://api.agent.example.:8443/api\"", cache.ValidationStateInsecure, 600)
	expired := peer.DiscoveryStatus().Expires.Add(time.Second)
	if n := tm.refreshExpiredDiscoveries(context.Background(), expired); n != 1 {
		t.Fatalf("refreshed %d peers after expiry, want 1", n)
	}
	if peer.GetAPIEndpoint() != "" || peer.MechanismAddress("API") != nil {
		t.Error("the refused API mechanism keeps its endpoint or address")
	}
	if a := peer.DNSCarrierAddress(); a != relocated {
		t.Errorf("DNSCarrierAddress %+v, want the relocate %+v: refusing API took the peer's own DNS address", a, relocated)
	}
	if tr := tm.SelectTransport(peer); tr == nil || tr.Name() != "DNS" {
		t.Errorf("SelectTransport chose %v, want DNS", tr)
	}
}
