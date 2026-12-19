package tui

import (
	"testing"

	"github.com/Varun0856/nocturn/internal/detector"
)

func diskTrend() detector.Finding {
	return detector.Finding{
		ID: "trend-disk-full:/", Severity: detector.Warning, Subject: "/",
		Title:  "Filesystem / will be full in about 3 days at the current rate",
		Detail: "It has been filling by 5.0 GiB a day over the last 2 days",
	}
}

func TestTrendFindingsJoinTheFindings(t *testing.T) {
	r := sampleReading() // two findings of its own
	r.Trends = []detector.Finding{diskTrend()}
	m, _ := testModelAt(t, r)
	m = resize(m, 160, 40) // wide enough for the whole title

	if len(m.findings) != 3 {
		t.Fatalf("got %d findings: %+v", len(m.findings), m.findings)
	}
	mustContain(t, view(m), "Findings · 3", "will be full in about 3 days", "1 warning")
}

func TestTrendFindingsAreReplacedByTheNextReading(t *testing.T) {
	r := sampleReading()
	r.Trends = []detector.Finding{diskTrend()}
	m, _ := testModelAt(t, r)

	r2 := sampleReading() // the agent no longer sees the trend
	m, _ = send(m, readingMsg(r2))
	if len(m.findings) != 2 {
		t.Errorf("the old trend finding should be gone: %+v", m.findings)
	}
}

func TestATrendFindingIsNotShownTwice(t *testing.T) {
	r := sampleReading()
	r.Trends = []detector.Finding{diskTrend(), diskTrend()}
	m, _ := testModelAt(t, r)
	if len(m.findings) != 3 {
		t.Errorf("got %d findings, want the duplicate merged", len(m.findings))
	}
}

func TestTrendFindingsCanBeExplained(t *testing.T) {
	r := sampleReading()
	r.Snapshot.Containers, r.Snapshot.Units = nil, nil // nothing wrong right now
	r.Trends = []detector.Finding{diskTrend()}
	m, f := testModelAt(t, r)

	m = withAdvice(t, m)
	if f.explainCalls != 1 || m.screen != screenAdvice {
		t.Errorf("a trend alone is worth explaining: calls = %d", f.explainCalls)
	}
}
