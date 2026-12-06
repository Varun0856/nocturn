package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Varun0856/nocturn/internal/detector"
)

func finding(id string, sev detector.Severity, withLogs bool) detector.Finding {
	f := detector.Finding{ID: id, Severity: sev, Subject: id, Title: "title " + id, Detail: "detail " + id}
	if withLogs {
		f.Logs = &detector.LogRef{Kind: detector.LogDocker, Name: id}
	}
	return f
}

func TestReportNoFindings(t *testing.T) {
	var out bytes.Buffer
	report(context.Background(), &out, nil, nil)
	if !strings.Contains(out.String(), "no problems found") {
		t.Errorf("output = %q", out.String())
	}
}

func TestReportShowsLogsForWarningsAndAbove(t *testing.T) {
	var fetched []string
	fetch := func(_ context.Context, ref detector.LogRef) (string, error) {
		fetched = append(fetched, ref.Name)
		return "line one\nline two\n", nil
	}
	findings := []detector.Finding{
		finding("crit", detector.Critical, true),
		finding("info", detector.Info, true),
	}

	var out bytes.Buffer
	report(context.Background(), &out, findings, fetch)

	if len(fetched) != 1 || fetched[0] != "crit" {
		t.Errorf("fetched logs for %v, want only [crit]", fetched)
	}
	s := out.String()
	for _, want := range []string{"CRITICAL", "title crit", "detail crit", "| line one", "| line two", "INFO"} {
		if !strings.Contains(s, want) {
			t.Errorf("output is missing %q:\n%s", want, s)
		}
	}
}

func TestReportLimitsHowManyFindingsGetLogs(t *testing.T) {
	calls := 0
	fetch := func(context.Context, detector.LogRef) (string, error) {
		calls++
		return "x\n", nil
	}
	var findings []detector.Finding
	for i := 0; i < 6; i++ {
		findings = append(findings, finding(fmt.Sprintf("c%d", i), detector.Critical, true))
	}

	var out bytes.Buffer
	report(context.Background(), &out, findings, fetch)
	if calls != maxLogFindings {
		t.Errorf("fetched logs %d times, want %d", calls, maxLogFindings)
	}
	if !strings.Contains(out.String(), "title c5") {
		t.Error("findings beyond the log limit should still be listed")
	}
}

func TestReportLogProblems(t *testing.T) {
	tests := map[string]struct {
		text string
		err  error
		want string
	}{
		"error": {err: errors.New("permission denied"), want: "could not read logs: permission denied"},
		"empty": {text: "  \n", want: "no recent log lines"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			fetch := func(context.Context, detector.LogRef) (string, error) { return tt.text, tt.err }
			var out bytes.Buffer
			report(context.Background(), &out, []detector.Finding{finding("a", detector.Critical, true)}, fetch)
			if !strings.Contains(out.String(), tt.want) {
				t.Errorf("output missing %q:\n%s", tt.want, out.String())
			}
		})
	}
}
