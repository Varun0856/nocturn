package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Varun0856/nocturn/internal/advisor"
	"github.com/Varun0856/nocturn/internal/detector"
	"github.com/Varun0856/nocturn/internal/safety"
)

type fakeExplainer struct {
	advice advisor.Advice
	err    error
	calls  int
	got    advisor.Input
}

func (f *fakeExplainer) Explain(_ context.Context, in advisor.Input) (advisor.Advice, error) {
	f.calls++
	f.got = in
	return f.advice, f.err
}

type fakeExec struct {
	ran  []string
	whys []string
	out  string
	err  error
}

func (f *fakeExec) Execute(_ context.Context, command, why string) (string, error) {
	f.ran = append(f.ran, command)
	f.whys = append(f.whys, why)
	return f.out, f.err
}

func twoSuggestions() advisor.Advice {
	return advisor.Advice{
		Summary: "nginx cannot bind to port 80",
		Causes:  []string{"another process holds port 80"},
		Suggestions: []advisor.Suggestion{
			{Command: "ss -ltnp", Reason: "see who listens on 80", Level: safety.Read},
			{Command: "systemctl restart nginx", Reason: "retry after freeing the port", Level: safety.Write},
		},
	}
}

func oneFinding() []detector.Finding {
	return []detector.Finding{finding("nginx", detector.Critical, true)}
}

func runFlow(t *testing.T, input string, findings []detector.Finding, d explainDeps) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := explainFlow(context.Background(), bufio.NewReader(strings.NewReader(input)), &out, findings, d)
	return out.String(), err
}

func TestExplainNoFindingsSkipsTheModel(t *testing.T) {
	ex := &fakeExplainer{}
	out, err := runFlow(t, "", nil, explainDeps{advise: ex, run: &fakeExec{}})
	if err != nil || !strings.Contains(out, "no problems found") {
		t.Fatalf("out = %q, err = %v", out, err)
	}
	if ex.calls != 0 {
		t.Error("the model was asked about nothing")
	}
}

func TestExplainShowsAdvice(t *testing.T) {
	adv := twoSuggestions()
	adv.Dropped, adv.Redacted = 2, 3
	out, err := runFlow(t, "\n", oneFinding(), explainDeps{
		advise: &fakeExplainer{advice: adv}, run: &fakeExec{}, target: "llama3.2 at http://127.0.0.1:11434",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"asking llama3.2 at http://127.0.0.1:11434",
		"Summary", "nginx cannot bind to port 80",
		"Likely causes", "another process holds port 80",
		fmt.Sprintf("1. [%s] ss -ltnp", safety.Read),
		fmt.Sprintf("2. [%s] systemctl restart nginx", safety.Write),
		"nothing runs until you choose one",
		"2 suggestion(s) were dropped", "3 possible secret(s) were masked",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output is missing %q:\n%s", want, out)
		}
	}
}

func TestExplainRunsTheChosenSuggestion(t *testing.T) {
	run := &fakeExec{out: "done\n"}
	out, err := runFlow(t, "2\nq\n", oneFinding(), explainDeps{advise: &fakeExplainer{advice: twoSuggestions()}, run: run})
	if err != nil {
		t.Fatal(err)
	}
	if len(run.ran) != 1 || run.ran[0] != "systemctl restart nginx" {
		t.Fatalf("ran %v, want only the second suggestion", run.ran)
	}
	if !strings.Contains(run.whys[0], "retry after freeing the port") {
		t.Errorf("approver would not see the model's reason: %q", run.whys[0])
	}
	if !strings.Contains(out, "done") {
		t.Errorf("command output was not shown:\n%s", out)
	}
}

func TestExplainBlankLineQuitsWithoutRunning(t *testing.T) {
	run := &fakeExec{}
	if _, err := runFlow(t, "\n", oneFinding(), explainDeps{advise: &fakeExplainer{advice: twoSuggestions()}, run: run}); err != nil {
		t.Fatal(err)
	}
	if len(run.ran) != 0 {
		t.Errorf("ran %v without being asked", run.ran)
	}
}

func TestExplainEndOfInputQuits(t *testing.T) {
	run := &fakeExec{}
	if _, err := runFlow(t, "", oneFinding(), explainDeps{advise: &fakeExplainer{advice: twoSuggestions()}, run: run}); err != nil {
		t.Fatal(err)
	}
	if len(run.ran) != 0 {
		t.Errorf("ran %v on end of input", run.ran)
	}
}

func TestExplainRejectsBadChoices(t *testing.T) {
	run := &fakeExec{}
	out, err := runFlow(t, "abc\n9\n0\n1\n\n", oneFinding(), explainDeps{advise: &fakeExplainer{advice: twoSuggestions()}, run: run})
	if err != nil {
		t.Fatal(err)
	}
	if len(run.ran) != 1 || run.ran[0] != "ss -ltnp" {
		t.Errorf("ran %v, want only the first suggestion", run.ran)
	}
	if n := strings.Count(out, "enter a number from 1 to 2"); n != 3 {
		t.Errorf("bad-choice message shown %d times, want 3", n)
	}
}

func TestExplainReportsRunErrorsAndContinues(t *testing.T) {
	run := &fakeExec{err: errors.New("command denied")}
	out, err := runFlow(t, "1\n2\n\n", oneFinding(), explainDeps{advise: &fakeExplainer{advice: twoSuggestions()}, run: run})
	if err != nil {
		t.Fatal(err)
	}
	if len(run.ran) != 2 {
		t.Errorf("ran %v, want both choices attempted", run.ran)
	}
	if !strings.Contains(out, "error: command denied") {
		t.Errorf("error was not shown:\n%s", out)
	}
}

func TestExplainReturnsModelErrors(t *testing.T) {
	boom := errors.New("connection refused")
	_, err := runFlow(t, "", oneFinding(), explainDeps{advise: &fakeExplainer{err: boom}, run: &fakeExec{}})
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want it to wrap %v", err, boom)
	}
}

func TestExplainUnstructuredReplyIsLabelled(t *testing.T) {
	adv := advisor.Advice{Summary: "just some prose", Unstructured: true}
	out, err := runFlow(t, "", oneFinding(), explainDeps{advise: &fakeExplainer{advice: adv}, run: &fakeExec{}})
	if err != nil || !strings.Contains(out, "raw answer") || !strings.Contains(out, "just some prose") {
		t.Fatalf("out = %q, err = %v", out, err)
	}
}

func TestExplainCollectsLogsForUrgentFindings(t *testing.T) {
	ex := &fakeExplainer{}
	fetch := func(_ context.Context, ref detector.LogRef) (string, error) {
		if ref.Name == "bad" {
			return "", errors.New("permission denied")
		}
		return "log of " + ref.Name, nil
	}
	findings := []detector.Finding{
		finding("good", detector.Critical, true),
		finding("bad", detector.Critical, true),
		finding("minor", detector.Info, true),
	}
	if _, err := runFlow(t, "", findings, explainDeps{fetch: fetch, advise: ex, run: &fakeExec{}}); err != nil {
		t.Fatal(err)
	}
	if len(ex.got.Logs) != 1 || ex.got.Logs["good"] != "log of good" {
		t.Errorf("logs passed to the model = %v, want only the good one", ex.got.Logs)
	}
	if len(ex.got.Findings) != 3 {
		t.Errorf("findings passed = %d, want all 3", len(ex.got.Findings))
	}
}
