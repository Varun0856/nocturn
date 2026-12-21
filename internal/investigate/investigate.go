// Package investigate works out likely causes. It combines findings with
// process, network and kernel data, logs and the history, and produces
// hypotheses: each separates what was observed from what is only suspected,
// says how sure it is, and lists what could not be checked.
//
// It is plain rules, not a model. A model can later explain the result, but it
// cannot change it.
package investigate

import (
	"cmp"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Varun0856/nocturn/internal/collector"
	"github.com/Varun0856/nocturn/internal/detector"
	"github.com/Varun0856/nocturn/internal/remediate"
)

// Where a piece of evidence came from.
const (
	SrcKernel  = "kernel log"
	SrcProcess = "processes"
	SrcService = "service state"
	SrcLogs    = "logs"
	SrcHistory = "history"
	SrcNetwork = "network"
	SrcMetrics = "metrics"
)

const downstreamWindow = 15 * time.Minute

// Evidence is one observed fact.
type Evidence struct {
	ID     string // E1, E2, ... unique within one investigation
	Source string
	Text   string
}

// Hypothesis is a suspected cause. Cause is a guess; Evidence is observed.
type Hypothesis struct {
	Cause      string
	Explains   []string // findings this accounts for
	Possibly   []string // findings that may be downstream of it
	Evidence   []Evidence
	Confidence string // "high", "medium" or "low": how many independent sources agree
	Missing    []string
	Checks     []string // read-only commands that would settle it
	Plans      []remediate.Plan
}

// Incident is a finding over time, from the history.
type Incident struct {
	ID    string
	First time.Time
}

// Input is everything the investigation looks at.
type Input struct {
	Snapshot    collector.Snapshot
	Findings    []detector.Finding
	Logs        map[string]string // recent log text, keyed by finding ID
	Incidents   []Incident
	HaveHistory bool // false when there is no history, so a lack of incidents means "unknown"
	Now         time.Time
}

type run struct{ in Input }

func (r run) prefix(p string) []detector.Finding {
	var out []detector.Finding
	for _, f := range r.in.Findings {
		if strings.HasPrefix(f.ID, p) {
			out = append(out, f)
		}
	}
	return out
}

func (r run) finding(id string) (detector.Finding, bool) {
	for _, f := range r.in.Findings {
		if f.ID == id {
			return f, true
		}
	}
	return detector.Finding{}, false
}

func (r run) container(name string) (collector.Container, bool) {
	for _, c := range r.in.Snapshot.Containers {
		if c.Name == name {
			return c, true
		}
	}
	return collector.Container{}, false
}

func (r run) unit(name string) (collector.Unit, bool) {
	for _, u := range r.in.Snapshot.Units {
		if u.Name == name {
			return u, true
		}
	}
	return collector.Unit{}, false
}

func (r run) kernel(proc, kind string) (collector.KernelEvent, bool) {
	var best collector.KernelEvent
	found := false
	for _, e := range r.in.Snapshot.KernelEvents {
		if e.Kind == kind && e.Process == proc && (!found || e.Time.After(best.Time)) {
			best, found = e, true
		}
	}
	return best, found
}

func (r run) logs(id string) string { return r.in.Logs[id] }

func (h *Hypothesis) see(source, text string) {
	h.Evidence = append(h.Evidence, Evidence{Source: source, Text: text})
}

func (h *Hypothesis) explain(ids ...string) {
	for _, id := range ids {
		if !slices.Contains(h.Explains, id) {
			h.Explains = append(h.Explains, id)
		}
	}
}

// plan adds a fix if the policy allows it, and says so when it does not.
func (h *Hypothesis) plan(r run, problem string, a remediate.Action) {
	p, err := remediate.NewPlan(problem, nil, a)
	if err == nil {
		err = remediate.Validate(p, r.in.Snapshot)
	}
	if err != nil {
		h.Missing = append(h.Missing, fmt.Sprintf("No automatic fix is offered for %s %s: %s", a.Kind, a.Target, strings.TrimPrefix(err.Error(), "remediate: ")))
		return
	}
	h.Plans = append(h.Plans, p)
}

// Run investigates, returning hypotheses with the most convincing first.
func Run(in Input) []Hypothesis {
	if in.Now.IsZero() {
		in.Now = time.Now()
	}
	r := run{in}

	var hyps []Hypothesis
	for _, rule := range []func(run) []Hypothesis{oomRule, portConflictRule, diskRule, crashLoopRule, memoryPressureRule} {
		hyps = append(hyps, rule(r)...)
	}
	for i := range hyps {
		hyps[i].Confidence = confidence(hyps[i])
	}
	slices.SortStableFunc(hyps, func(a, b Hypothesis) int {
		if c := cmp.Compare(rank(b.Confidence), rank(a.Confidence)); c != 0 {
			return c
		}
		return cmp.Compare(len(b.Explains), len(a.Explains))
	})

	n := 0
	for i := range hyps {
		ids := make([]string, len(hyps[i].Evidence))
		for j := range hyps[i].Evidence {
			n++
			ids[j] = fmt.Sprintf("E%d", n)
			hyps[i].Evidence[j].ID = ids[j]
		}
		for j := range hyps[i].Plans {
			hyps[i].Plans[j].Evidence = ids
		}
	}
	return hyps
}

// confidence is how many independent kinds of evidence agree: three or more is
// high, two is medium, one is low.
func confidence(h Hypothesis) string {
	sources := map[string]bool{}
	for _, e := range h.Evidence {
		sources[e.Source] = true
	}
	switch {
	case len(sources) >= 3:
		return "high"
	case len(sources) == 2:
		return "medium"
	}
	return "low"
}

func rank(c string) int {
	switch c {
	case "high":
		return 3
	case "medium":
		return 2
	}
	return 1
}

// Unexplained returns the findings that no hypothesis accounts for.
func Unexplained(findings []detector.Finding, hyps []Hypothesis) []detector.Finding {
	covered := map[string]bool{}
	for _, h := range hyps {
		for _, id := range h.Explains {
			covered[id] = true
		}
		for _, id := range h.Possibly {
			covered[id] = true
		}
	}
	var out []detector.Finding
	for _, f := range findings {
		if !covered[f.ID] {
			out = append(out, f)
		}
	}
	return out
}

// ---- rules -------------------------------------------------------------------

// oomRule: the kernel killed something for lack of memory.
func oomRule(r run) []Hypothesis {
	var out []Hypothesis
	for _, f := range r.prefix("kernel-oom:") {
		proc := strings.TrimPrefix(f.ID, "kernel-oom:")
		ev, haveEvent := r.kernel(proc, collector.KernelOOM)

		h := Hypothesis{Cause: fmt.Sprintf("the machine ran out of memory and the kernel killed %s", proc)}
		if haveEvent && ev.CgroupLimit {
			h.Cause = fmt.Sprintf("%s reached the memory limit of its container or service, and the kernel killed it", proc)
		}
		h.explain(f.ID)
		h.see(SrcKernel, f.Title+". "+f.Detail)

		if c, ok := r.container(proc); ok && c.State != "running" {
			h.see(SrcService, fmt.Sprintf("container %s is %s (%s)", proc, c.State, c.Status))
			h.explain("container-exited:"+proc, "container-restarting:"+proc)
			if c.State == "exited" {
				h.plan(r, "Bring "+proc+" back after the memory kill", remediate.Action{Kind: remediate.StartContainer, Target: proc})
			}
		}
		if u, ok := r.unit(proc + ".service"); ok && u.Active == "failed" {
			h.see(SrcService, fmt.Sprintf("service %s has failed", u.Name))
			h.explain("unit-failed:" + u.Name)
			h.plan(r, "Bring "+u.Name+" back after the memory kill", remediate.Action{Kind: remediate.RestartService, Target: u.Name})
		}

		short := false
		for _, m := range r.prefix("pressure-memory") {
			h.see(SrcMetrics, m.Title+". "+m.Detail)
			h.explain(m.ID)
			short = true
		}
		for _, m := range r.prefix("process-memory:") {
			if m.Subject == proc {
				h.see(SrcProcess, m.Title+". "+m.Detail)
				h.explain(m.ID)
				short = true
			}
		}
		if m, ok := r.finding("trend-leak:" + proc); ok {
			h.see(SrcHistory, m.Title+". "+m.Detail)
			h.explain(m.ID)
			short = true
		}
		if short {
			h.Missing = append(h.Missing, "Restarting it brings it back but does not fix the memory shortage, so it can be killed again")
		}

		if haveEvent {
			if !r.in.HaveHistory {
				h.Missing = append(h.Missing, "Whether other failures followed the kill could not be checked: there is no history (is the agent running?)")
			}
			for _, inc := range r.in.Incidents {
				failure := strings.HasPrefix(inc.ID, "container-restarting:") || strings.HasPrefix(inc.ID, "unit-failed:")
				if !failure || strings.HasSuffix(inc.ID, ":"+proc) || strings.HasSuffix(inc.ID, ":"+proc+".service") {
					continue
				}
				if d := inc.First.Sub(ev.Time); d >= 0 && d <= downstreamWindow && !slices.Contains(h.Possibly, inc.ID) {
					h.see(SrcHistory, fmt.Sprintf("%s began %s after the kill", inc.ID, spanText(d)))
					h.Possibly = append(h.Possibly, inc.ID)
				}
			}
		}
		out = append(out, h)
	}
	return out
}

var bindPortRe = regexp.MustCompile(`bind\(\) to \S*?:(\d{1,5}) failed`)

// portConflictRule: a service cannot start because something else holds its port.
func portConflictRule(r run) []Hypothesis {
	var out []Hypothesis
	for _, f := range r.prefix("unit-failed:") {
		logs := r.logs(f.ID)
		if !strings.Contains(strings.ToLower(logs), "address already in use") {
			continue
		}
		unit := strings.TrimPrefix(f.ID, "unit-failed:")
		h := Hypothesis{}
		h.explain(f.ID)
		h.see(SrcLogs, lineWith(logs, "address already in use"))

		m := bindPortRe.FindStringSubmatch(logs)
		if m == nil {
			h.Cause = unit + " cannot start because something already uses a port it needs"
			h.Missing = append(h.Missing, "The port could not be read from the logs")
			out = append(out, h)
			continue
		}
		port, _ := strconv.Atoi(m[1])
		h.Cause = fmt.Sprintf("%s cannot start because another program is already listening on port %d", unit, port)
		h.Checks = append(h.Checks, fmt.Sprintf("lsof -i :%d", port))

		var holder collector.Listener
		for _, l := range r.in.Snapshot.Network.Listeners {
			if l.Port == port && l.Process != "" && !strings.HasPrefix(unit, l.Process) {
				holder = l
				break
			}
		}
		if holder.Process == "" {
			h.Missing = append(h.Missing, "Which program holds the port could not be seen (run as root to see every owner)")
			out = append(out, h)
			continue
		}

		h.Cause = fmt.Sprintf("%s cannot start because %s (pid %d) is already listening on port %d", unit, holder.Process, holder.PID, port)
		h.see(SrcNetwork, fmt.Sprintf("%s (pid %d) listens on %s", holder.Process, holder.PID, net.JoinHostPort(holder.Address, strconv.Itoa(port))))
		if ou, ok := r.unit(holder.Process + ".service"); ok {
			h.see(SrcService, fmt.Sprintf("service %s is %s", ou.Name, ou.Active))
			h.plan(r, fmt.Sprintf("Free port %d", port), remediate.Action{Kind: remediate.StopService, Target: ou.Name})
			h.plan(r, "Start "+unit+" once the port is free", remediate.Action{Kind: remediate.RestartService, Target: unit})
		} else {
			h.Missing = append(h.Missing, fmt.Sprintf("No service named %s.service was found for that program, so no automatic fix is offered", holder.Process))
		}
		out = append(out, h)
	}
	return out
}

// diskRule: a full filesystem, especially when writes are failing.
func diskRule(r run) []Hypothesis {
	var disk []detector.Finding
	critical := false
	for _, f := range r.in.Findings {
		if f.ID == "disk" || strings.HasPrefix(f.ID, "disk:") || strings.HasPrefix(f.ID, "trend-disk-full:") {
			disk = append(disk, f)
			critical = critical || f.Severity == detector.Critical
		}
	}
	if len(disk) == 0 {
		return nil
	}
	var failing []string
	for id, text := range r.in.Logs {
		if strings.Contains(strings.ToLower(text), "no space left on device") {
			failing = append(failing, id)
		}
	}
	slices.Sort(failing)
	if len(failing) == 0 && !critical {
		return nil
	}

	h := Hypothesis{Cause: "a filesystem is full, so writes are failing"}
	if len(failing) == 0 {
		h.Cause = "a filesystem is nearly full and writes may start failing"
	}
	for _, f := range disk {
		src := SrcMetrics
		if strings.HasPrefix(f.ID, "trend-") {
			src = SrcHistory
		}
		h.see(src, f.Title+". "+f.Detail)
		h.explain(f.ID)
	}
	for _, id := range failing {
		h.see(SrcLogs, id+": "+lineWith(r.logs(id), "no space left on device"))
		h.explain(id)
	}
	h.Checks = []string{"df -h", "du -sh /var/log"}
	h.Missing = append(h.Missing, "What is using the space is not known: look at the biggest directories before deleting anything")
	return []Hypothesis{h}
}

// crashLoopRule: a container that keeps restarting, possibly because something it needs is down.
func crashLoopRule(r run) []Hypothesis {
	var out []Hypothesis
	for _, f := range r.prefix("container-restarting:") {
		name := strings.TrimPrefix(f.ID, "container-restarting:")
		h := Hypothesis{Cause: name + " keeps crashing and restarting, which also uses CPU"}
		h.explain(f.ID)
		h.see(SrcService, f.Title+". "+f.Detail)

		for _, p := range r.in.Snapshot.Processes {
			if p.Name == name && p.CPUPercent >= 20 {
				h.see(SrcProcess, fmt.Sprintf("%s (pid %d) uses %.0f%% of a CPU core", p.Name, p.PID, p.CPUPercent))
				break
			}
		}
		for _, m := range r.prefix("pressure-cpu") {
			h.see(SrcMetrics, m.Title)
			h.explain(m.ID)
		}

		logs := r.logs(f.ID)
		if line := lineWithAny(logs, "fatal", "panic", "refused", "error"); line != "" {
			h.see(SrcLogs, line)
		}
		lower := strings.ToLower(logs)
		dependency := false
		for _, c := range r.in.Snapshot.Containers {
			if c.Name == name || len(c.Name) < 3 || c.State == "running" || !strings.Contains(lower, strings.ToLower(c.Name)) {
				continue
			}
			h.Cause = fmt.Sprintf("%s keeps crashing because %s, which it depends on, is not running", name, c.Name)
			h.see(SrcService, fmt.Sprintf("container %s is %s (%s)", c.Name, c.State, c.Status))
			h.explain("container-exited:" + c.Name)
			if c.State == "exited" {
				h.plan(r, "Start "+c.Name+", which "+name+" needs", remediate.Action{Kind: remediate.StartContainer, Target: c.Name})
			}
			dependency = true
			break
		}
		if !dependency {
			h.Checks = append(h.Checks, "docker logs --tail 50 "+name)
			h.Missing = append(h.Missing, "Restarting it will not help until the reason it crashes is found; read its logs")
		}
		out = append(out, h)
	}
	return out
}

// memoryPressureRule: memory is tight but nothing was killed (yet).
func memoryPressureRule(r run) []Hypothesis {
	if len(r.prefix("kernel-oom:")) > 0 {
		return nil // the OOM hypothesis already covers it
	}
	pressure := r.prefix("pressure-memory")
	if len(pressure) == 0 {
		return nil
	}
	h := Hypothesis{Cause: "memory is tight and work is waiting for it"}
	for _, f := range pressure {
		h.see(SrcMetrics, f.Title+". "+f.Detail)
		h.explain(f.ID)
	}
	if top := collector.TopByMemory(r.in.Snapshot.Processes, 1); len(top) == 1 && r.in.Snapshot.System.MemTotal > 0 {
		p := top[0]
		pct := 100 * float64(p.RSSBytes) / float64(r.in.Snapshot.System.MemTotal)
		h.Cause = fmt.Sprintf("memory is tight; the biggest user is %s", p.Name)
		h.see(SrcProcess, fmt.Sprintf("%s (pid %d) holds %.1f GiB, %.0f%% of all memory, the most of any program", p.Name, p.PID, float64(p.RSSBytes)/(1<<30), pct))
		for _, f := range r.prefix("process-memory:") {
			if f.Subject == p.Name {
				h.explain(f.ID)
			}
		}
	}
	for _, f := range r.prefix("trend-leak:") {
		h.see(SrcHistory, f.Title)
		h.explain(f.ID)
	}
	h.Checks = []string{"free -m"}
	return []Hypothesis{h}
}

// ---- small helpers -------------------------------------------------------------

func lineWith(text, substr string) string {
	return lineWithAny(text, substr)
}

// lineWithAny returns the last line containing any of the words, trimmed.
func lineWithAny(text string, words ...string) string {
	lines := strings.Split(text, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		lower := strings.ToLower(lines[i])
		for _, w := range words {
			if strings.Contains(lower, strings.ToLower(w)) {
				line := strings.TrimSpace(lines[i])
				if r := []rune(line); len(r) > 200 {
					line = string(r[:200]) + "…"
				}
				return line
			}
		}
	}
	return ""
}

func spanText(d time.Duration) string {
	if d < time.Minute {
		return "under a minute"
	}
	if d < time.Hour {
		return fmt.Sprintf("%d minutes", int(d.Minutes()))
	}
	return fmt.Sprintf("%d hours", int(d.Hours()))
}
