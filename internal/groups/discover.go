package groups

import (
	"strings"

	"github.com/PelicanPlatform/classad/classad"
)

// jobProjection is the minimum set of attributes the matcher needs.
// Smaller projections keep the schedd query cheap.
var jobProjection = []string{
	"ClusterId", "ProcId", "Owner", "JobStatus",
	"RequestCpus", "RequestMemory", "RequestDisk",
	"Requirements",
	"JobUniverse", "Arch", "OpSys",
}

// projectJob turns a job classad into the JSON-friendly summary.
func projectJob(ad *classad.ClassAd, scheddName string) JobSummary {
	cluster, _ := ad.EvaluateAttrInt("ClusterId")
	proc, _ := ad.EvaluateAttrInt("ProcId")
	owner, _ := ad.EvaluateAttrString("Owner")
	cpus, _ := ad.EvaluateAttrInt("RequestCpus")
	mem, _ := ad.EvaluateAttrInt("RequestMemory")
	disk, _ := ad.EvaluateAttrInt("RequestDisk")
	status, _ := ad.EvaluateAttrInt("JobStatus")

	if cpus == 0 {
		cpus = 1
	}
	if mem == 0 {
		mem = 1024
	}
	if disk == 0 {
		disk = 1024
	}

	reqs := ""
	if expr, ok := ad.Lookup("Requirements"); ok {
		reqs = expr.String()
	}

	return JobSummary{
		ClusterID:    int(cluster),
		ProcID:       int(proc),
		Schedd:       scheddName,
		Owner:        owner,
		RequestCPUs:  int(cpus),
		RequestMem:   int(mem),
		RequestDisk:  int(disk),
		JobStatus:    int(status),
		Requirements: reqs,
	}
}

// synthMachineAd builds a ClassAd that represents one factory entry —
// a synthetic machine the job would land on if the factory provisioned
// it. We populate the usual matchmaking attributes and merge
// operator-supplied ExtraClassAd verbatim.
func synthMachineAd(e FactoryEntry) *classad.ClassAd {
	ad := classad.New()
	ad.InsertAttr("Cpus", int64(e.CPUs))
	ad.InsertAttr("TotalCpus", int64(e.CPUs))
	ad.InsertAttr("Memory", int64(e.MemoryMB))
	ad.InsertAttr("TotalMemory", int64(e.MemoryMB))
	ad.InsertAttr("Disk", int64(e.DiskMB))
	ad.InsertAttrString("Arch", e.Arch)
	ad.InsertAttrString("OpSys", e.OpSys)
	ad.InsertAttrString("OpSysAndVer", e.OpSys)
	if e.Site != "" {
		ad.InsertAttrString("GLIDEIN_Site", e.Site)
	}
	ad.InsertAttrString("HTGooseFactoryEntry", e.Name)

	// ExtraClassAd is operator-supplied free-form text: a sequence of
	// `Attribute = expression` lines, semicolon- or newline-
	// separated. We parse each one as an expression via ParseExpr —
	// avoids the new-style ClassAd literal syntax that ParseOld
	// expects, and keeps Requirements = (TARGET.X > Y) shaped exprs
	// intact rather than collapsing them to string literals.
	for _, line := range splitExtraClassAd(e.ExtraClassAd) {
		name, exprStr, ok := splitAttrAssignment(line)
		if !ok {
			continue
		}
		exprObj, err := classad.ParseExpr(exprStr)
		if err != nil {
			continue
		}
		ad.InsertExpr(name, exprObj)
	}
	return ad
}

// splitExtraClassAd cuts the operator-supplied ExtraClassAd into
// individual `name = expr` lines. Both newline and semicolon
// separators are tolerated since operators write either depending
// on whether they paste from a submit file (newlines) or a UI
// single-line field (semicolons).
func splitExtraClassAd(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	// Normalise: turn semicolons into newlines, then split.
	norm := strings.ReplaceAll(s, ";", "\n")
	out := []string{}
	for _, line := range strings.Split(norm, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out
}

// splitAttrAssignment parses `Name = expression`. Returns the name,
// the trimmed expression, and ok=true on success.
func splitAttrAssignment(line string) (string, string, bool) {
	eq := strings.IndexByte(line, '=')
	if eq < 0 {
		return "", "", false
	}
	name := strings.TrimSpace(line[:eq])
	expr := strings.TrimSpace(line[eq+1:])
	if name == "" || expr == "" {
		return "", "", false
	}
	return name, expr, true
}

// jobCouldRun decides whether a job ad would (likely) match the
// synthetic machine ad for a factory entry. We do two checks:
//
//  1. Resource fit (cheap, always applied): the entry has enough
//     CPUs/Memory/Disk to satisfy Request* — these are concrete
//     numbers, easy to compare without an evaluator.
//
//  2. If the job advertises a Requirements expression, evaluate it
//     against the machine ad as the target. A false result rules the
//     entry out; UNDEFINED is treated as "no opinion" (i.e. allowed)
//     to stay forgiving while the schemas drift.
//
// We deliberately skip the reverse direction (machine.Start vs job)
// because synthetic machine ads don't have a meaningful Start expr.
func jobCouldRun(job *classad.ClassAd, machine *classad.ClassAd, e FactoryEntry) bool {
	reqCPU, _ := job.EvaluateAttrInt("RequestCpus")
	if reqCPU == 0 {
		reqCPU = 1
	}
	reqMem, _ := job.EvaluateAttrInt("RequestMemory")
	if reqMem == 0 {
		reqMem = 1024
	}
	reqDisk, _ := job.EvaluateAttrInt("RequestDisk")
	if reqDisk == 0 {
		reqDisk = 1024
	}
	if int(reqCPU) > e.CPUs || int(reqMem) > e.MemoryMB || int(reqDisk) > e.DiskMB {
		return false
	}

	if expr, ok := job.Lookup("Requirements"); ok {
		v := job.EvaluateExprWithTarget(expr, machine)
		if v.IsError() {
			return false
		}
		if v.IsBool() {
			b, err := v.BoolValue()
			if err == nil && !b {
				return false
			}
		}
		// Undefined or non-bool → "no opinion", treat as allowed.
	}
	return true
}
