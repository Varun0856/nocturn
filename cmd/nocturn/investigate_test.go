package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Varun0856/nocturn/internal/investigate"
)

func demoInvestigation(t *testing.T) ([]investigate.Hypothesis, investigate.Input) {
	t.Helper()
	in, err := gatherInvestigation(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	return investigate.Run(in), in
}

func TestInvestigateTheDemoReadsLikeAnAnswer(t *testing.T) {
	hyps, in := demoInvestigation(t)
	var out bytes.Buffer
	renderInvestigation(&out, hyps, investigate.Unexplained(in.Findings, hyps))
	s := out.String()
	for _, want := range []string{
		"1. Likely cause:", "[confidence:", "Observed", "E1", "kernel log", "service state",
		"Not known or not checked", "Read-only checks", "lsof -i :80",
		"Possible fix, in this order", "[write] docker start postgres", "impact:", "undo:",
		"apache2 (pid 912)", "Not explained by any cause above", "not proof",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("the report is missing %q:\n%s", want, s)
		}
	}
}

func TestInvestigateJSON(t *testing.T) {
	hyps, in := demoInvestigation(t)
	data, err := json.Marshal(buildInvestigationJSON(hyps, investigate.Unexplained(in.Findings, hyps)))
	if err != nil {
		t.Fatal(err)
	}
	var got jsonInvestigation
	if err := json.Unmarshal(data, &got); err != nil || len(got.Hypotheses) < 3 {
		t.Fatalf("got %d hypotheses, %v\n%s", len(got.Hypotheses), err, data)
	}
	if strings.Contains(string(data), "null") {
		t.Errorf("empty lists must be [], not null:\n%s", data)
	}
	for _, h := range got.Hypotheses {
		for _, p := range h.Plans {
			if p.Risk != "write" || len(p.Evidence) == 0 || p.Rollback == "" {
				t.Errorf("incomplete plan: %+v", p)
			}
		}
	}
}

func TestInvestigateCommand(t *testing.T) {
	setup(t)
	out, err := runWith(t, "", "investigate", "--demo")
	if err != nil || !strings.Contains(out, "Likely cause") {
		t.Fatalf("out = %q, err = %v", out, err)
	}
	if out, err = runWith(t, "", "investigate", "--demo", "--json"); err != nil || !json.Valid([]byte(out)) {
		t.Errorf("json: %q, %v", out, err)
	}
	if out, _ = runWith(t, "", "investigate", "--help"); !strings.Contains(out, "Usage: nocturn investigate") {
		t.Errorf("help: %q", out)
	}
	if _, err := runWith(t, "", "investigate", "extra"); err == nil {
		t.Error("stray arguments")
	}
}

func TestNothingToInvestigateSaysSo(t *testing.T) {
	var out bytes.Buffer
	renderInvestigation(&out, nil, nil)
	if !strings.Contains(out.String(), "no findings") {
		t.Errorf("out = %q", out.String())
	}
}
