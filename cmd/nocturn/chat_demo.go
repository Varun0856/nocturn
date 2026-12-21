package main

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/Varun0856/nocturn/internal/llm"
)

// demoModel stands in for a language model in `nocturn chat --demo`. It is a
// script, not a model: it calls the real tools and cites the real evidence, but
// what it says is written in advance. Everything around it (the tools, the
// citation checks, the safety rules) is the real thing.
type demoModel struct{}

var resultRe = regexp.MustCompile(`(T\d+) from (\w+)`)

var demoFixes = []map[string]string{
	{"action": "stop_service", "target": "apache2.service", "problem": "free port 80 for nginx"},
	{"action": "restart_service", "target": "nginx.service", "problem": "start nginx once port 80 is free"},
	{"action": "start_container", "target": "postgres", "problem": "api needs postgres"},
}

func (demoModel) Chat(_ context.Context, req llm.Request) (string, error) {
	var question string
	questionAt := -1
	ids := map[string]string{} // tool name -> id of its result
	for i, m := range req.Messages {
		if m.Role != "user" {
			continue
		}
		if q, ok := strings.CutPrefix(m.Content, "Question: "); ok {
			question, questionAt = q, i
		}
		for _, hit := range resultRe.FindAllStringSubmatch(m.Content, -1) {
			ids[hit[2]] = hit[1]
		}
	}
	fixCalls := 0
	for i, m := range req.Messages {
		if i > questionAt && m.Role == "user" && strings.HasPrefix(m.Content, "RESULT ") && strings.Contains(m.Content, "from propose_fix") {
			fixCalls++
		}
	}

	q := strings.ToLower(question)
	call := func(tool string, args map[string]string) (string, error) {
		b, _ := json.Marshal(map[string]any{"tool": tool, "args": args})
		return string(b), nil
	}
	wantsFix := strings.Contains(q, "fix") || strings.Contains(q, "recommend") || strings.Contains(q, "what should") || strings.Contains(q, "do about")

	switch {
	case ids["findings"] == "":
		return call("findings", nil)
	case ids["investigate"] == "":
		return call("investigate", nil)
	case wantsFix && fixCalls < len(demoFixes):
		return call("propose_fix", demoFixes[fixCalls])
	case strings.Contains(q, "log") && ids["logs"] == "":
		name := "api"
		if strings.Contains(q, "postgres") {
			name = "postgres"
		}
		return call("logs", map[string]string{"kind": "docker", "name": name})
	}

	type fact struct {
		Text string   `json:"text"`
		Cite []string `json:"cite"`
	}
	facts := []fact{
		{"nginx cannot start because apache2 (pid 912) is already listening on port 80", []string{ids["investigate"]}},
		{"postgres was killed by the kernel for lack of memory, and api keeps restarting because it depends on postgres", []string{ids["investigate"], ids["findings"]}},
	}
	if id := ids["logs"]; id != "" {
		facts = append(facts, fact{"the container logs show connections being refused", []string{id}})
	}
	answer := map[string]any{"facts": facts,
		"hypotheses": []string{"once postgres is running again, api should recover without being restarted"},
		"unknown":    []string{"why postgres needed so much memory: the agent's history would show whether it has been growing"},
	}
	b, _ := json.Marshal(map[string]any{"answer": answer})
	return string(b), nil
}
