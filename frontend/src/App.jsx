import { useState } from "react";
import {
  ShieldCheck,
  ShieldAlert,
  GitPullRequest,
  Copy,
  Check,
  Clock,
  Activity,
  FileCode2,
} from "lucide-react";
import { mockScans } from "./data/mockScans";

const severityStyle = {
  CRITICAL: "bg-red-500/15 text-red-400 border border-red-500/30",
  HIGH: "bg-orange-500/15 text-orange-400 border border-orange-500/30",
  MEDIUM: "bg-yellow-500/15 text-yellow-300 border border-yellow-500/30",
  LOW: "bg-blue-500/15 text-blue-300 border border-blue-500/30",
};

export default function App() {
  const [selectedScan, setSelectedScan] = useState(mockScans[0]);
  const [selectedFinding, setSelectedFinding] = useState(
    mockScans[0].findings[0] || null
  );
  const [copiedId, setCopiedId] = useState(null);

  const totalFindings = mockScans.flatMap((s) => s.findings);
  const criticalCount = totalFindings.filter((f) => f.severity === "CRITICAL").length;
  const highCount = totalFindings.filter((f) => f.severity === "HIGH").length;
  const mediumCount = totalFindings.filter((f) => f.severity === "MEDIUM").length;
  const avgScore = Math.round(
    mockScans.reduce((acc, s) => acc + s.security_score, 0) / mockScans.length
  );
  const avgMttr = Math.round(
    mockScans.reduce((acc, s) => acc + s.mttr_mins, 0) / mockScans.length
  );

  const handleSelectScan = (scan) => {
    setSelectedScan(scan);
    setSelectedFinding(scan.findings[0] || null);
  };

  const handleCopy = (id, text) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1500);
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 font-sans">
      {/* Header */}
      <header className="border-b border-slate-800 bg-slate-900/70 backdrop-blur sticky top-0 z-10">
        <div className="max-w-7xl mx-auto px-6 py-4 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-emerald-500/15 border border-emerald-500/30">
              <ShieldCheck className="w-6 h-6 text-emerald-400" />
            </div>
            <div>
              <h1 className="text-xl font-bold tracking-tight">PR-Sentinel</h1>
              <p className="text-xs text-slate-400">
                Automated DevSecOps Auditing & AI Auto-Remediation
              </p>
            </div>
          </div>
          <span className="text-xs px-3 py-1 rounded-full bg-slate-800 text-emerald-400 border border-slate-700">
            Mock Data Mode · DevSprint 2027
          </span>
        </div>
      </header>

      <main className="max-w-7xl mx-auto px-6 py-8 space-y-8">
        {/* KPI Cards */}
        <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="p-5 rounded-xl bg-slate-900 border border-slate-800">
            <div className="flex items-center justify-between text-slate-400 text-sm">
              <span>Repo Security Score</span>
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
            </div>
            <p className="text-3xl font-bold mt-2 text-emerald-400">
              {avgScore}
              <span className="text-base text-slate-500 font-normal">/100</span>
            </p>
          </div>

          <div className="p-5 rounded-xl bg-slate-900 border border-slate-800">
            <div className="flex items-center justify-between text-slate-400 text-sm">
              <span>PRs Scanned</span>
              <GitPullRequest className="w-4 h-4 text-sky-400" />
            </div>
            <p className="text-3xl font-bold mt-2">{mockScans.length}</p>
          </div>

          <div className="p-5 rounded-xl bg-slate-900 border border-slate-800">
            <div className="flex items-center justify-between text-slate-400 text-sm">
              <span>Critical / High Issues</span>
              <ShieldAlert className="w-4 h-4 text-red-400" />
            </div>
            <p className="text-3xl font-bold mt-2 text-red-400">
              {criticalCount + highCount}
            </p>
          </div>

          <div className="p-5 rounded-xl bg-slate-900 border border-slate-800">
            <div className="flex items-center justify-between text-slate-400 text-sm">
              <span>Avg. MTTR</span>
              <Clock className="w-4 h-4 text-amber-400" />
            </div>
            <p className="text-3xl font-bold mt-2">
              {avgMttr}
              <span className="text-base text-slate-500 font-normal"> mins</span>
            </p>
          </div>
        </section>

        {/* Severity Breakdown Bar */}
        <section className="p-5 rounded-xl bg-slate-900 border border-slate-800">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-sm font-semibold flex items-center gap-2 text-slate-200">
              <Activity className="w-4 h-4 text-slate-400" />
              Severity Breakdown
            </h2>
            <div className="flex gap-4 text-xs text-slate-400">
              <span className="text-red-400">Critical: {criticalCount}</span>
              <span className="text-orange-400">High: {highCount}</span>
              <span className="text-yellow-300">Medium: {mediumCount}</span>
            </div>
          </div>
          <div className="h-3 w-full rounded-full overflow-hidden bg-slate-800 flex">
            <div
              className="bg-red-500"
              style={{
                width: `${(criticalCount / (totalFindings.length || 1)) * 100}%`,
              }}
            />
            <div
              className="bg-orange-500"
              style={{
                width: `${(highCount / (totalFindings.length || 1)) * 100}%`,
              }}
            />
            <div
              className="bg-yellow-400"
              style={{
                width: `${(mediumCount / (totalFindings.length || 1)) * 100}%`,
              }}
            />
          </div>
        </section>

        {/* PR Scan History Table */}
        <section className="rounded-xl bg-slate-900 border border-slate-800 overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-800">
            <h2 className="font-semibold text-slate-100">Pull Request Scan History</h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-950/60 text-slate-400 text-xs uppercase">
                <tr>
                  <th className="px-5 py-3">PR</th>
                  <th className="px-5 py-3">Repository</th>
                  <th className="px-5 py-3">Status</th>
                  <th className="px-5 py-3">Score</th>
                  <th className="px-5 py-3">Findings</th>
                  <th className="px-5 py-3">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {mockScans.map((scan) => (
                  <tr
                    key={scan.id}
                    onClick={() => handleSelectScan(scan)}
                    className={`cursor-pointer transition-colors hover:bg-slate-800/60 ${
                      selectedScan.id === scan.id ? "bg-slate-800/80" : ""
                    }`}
                  >
                    <td className="px-5 py-4 font-medium text-sky-400">
                      #{scan.pr_number} {scan.pr_title}
                    </td>
                    <td className="px-5 py-4 text-slate-400">{scan.repo}</td>
                    <td className="px-5 py-4">
                      <span
                        className={`px-2.5 py-1 rounded-full text-xs font-medium ${
                          scan.status === "blocked"
                            ? "bg-red-500/15 text-red-400 border border-red-500/30"
                            : "bg-emerald-500/15 text-emerald-400 border border-emerald-500/30"
                        }`}
                      >
                        {scan.status === "blocked" ? "Blocked" : "Passed"}
                      </span>
                    </td>
                    <td className="px-5 py-4 font-semibold">{scan.security_score}</td>
                    <td className="px-5 py-4">{scan.findings.length}</td>
                    <td className="px-5 py-4 text-slate-400">{scan.timestamp}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {/* Findings & Diff Viewer */}
        <section className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          {/* Findings List */}
          <div className="lg:col-span-4 space-y-3">
            <h2 className="font-semibold text-slate-100">
              Findings for PR #{selectedScan.pr_number}
            </h2>
            {selectedScan.findings.length === 0 ? (
              <div className="p-6 rounded-xl bg-slate-900 border border-emerald-500/30 text-emerald-400 text-sm flex items-center gap-2">
                <ShieldCheck className="w-5 h-5" />
                No vulnerabilities detected in this PR.
              </div>
            ) : (
              selectedScan.findings.map((finding) => (
                <button
                  key={finding.id}
                  onClick={() => setSelectedFinding(finding)}
                  className={`w-full text-left p-4 rounded-xl border transition-colors ${
                    selectedFinding?.id === finding.id
                      ? "bg-slate-800 border-sky-500/50"
                      : "bg-slate-900 border-slate-800 hover:border-slate-700"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-sm">{finding.type}</span>
                    <span
                      className={`px-2 py-0.5 rounded text-[11px] font-medium ${
                        severityStyle[finding.severity]
                      }`}
                    >
                      {finding.severity}
                    </span>
                  </div>
                  <p className="text-xs text-slate-400 mt-1 flex items-center gap-1.5">
                    <FileCode2 className="w-3.5 h-3.5" />
                    {finding.file}:{finding.line} · {finding.scanner}
                  </p>
                </button>
              ))
            )}
          </div>

          {/* Exploit Walkthrough & Patch Diff */}
          <div className="lg:col-span-8">
            {selectedFinding ? (
              <div className="p-6 rounded-xl bg-slate-900 border border-slate-800 space-y-5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h3 className="text-lg font-bold">{selectedFinding.type}</h3>
                    <p className="text-xs text-slate-400">
                      {selectedFinding.file} (Line {selectedFinding.line}) · Detected by{" "}
                      {selectedFinding.scanner}
                    </p>
                  </div>
                  <span
                    className={`px-3 py-1 rounded-full text-xs font-medium ${
                      severityStyle[selectedFinding.severity]
                    }`}
                  >
                    {selectedFinding.severity}
                  </span>
                </div>

                <div className="p-4 rounded-lg bg-slate-950 border border-slate-800">
                  <p className="text-xs font-semibold uppercase text-slate-400 mb-1">
                    Plain-English Exploit Walkthrough
                  </p>
                  <p className="text-sm text-slate-200 leading-relaxed">
                    {selectedFinding.exploit_walkthrough}
                  </p>
                </div>

                <div className="space-y-3">
                  <div>
                    <p className="text-xs font-semibold uppercase text-red-400 mb-1">
                      Vulnerable Code
                    </p>
                    <pre className="p-4 rounded-lg bg-red-950/30 border border-red-500/30 text-red-200 text-xs overflow-x-auto">
                      <code>- {selectedFinding.original_code}</code>
                    </pre>
                  </div>

                  <div>
                    <div className="flex items-center justify-between mb-1">
                      <p className="text-xs font-semibold uppercase text-emerald-400">
                        AI Suggested Auto-Patch
                      </p>
                      <button
                        onClick={() =>
                          handleCopy(selectedFinding.id, selectedFinding.suggested_patch)
                        }
                        className="flex items-center gap-1.5 text-xs px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700"
                      >
                        {copiedId === selectedFinding.id ? (
                          <>
                            <Check className="w-3.5 h-3.5 text-emerald-400" />
                            Copied
                          </>
                        ) : (
                          <>
                            <Copy className="w-3.5 h-3.5" />
                            Copy Patch
                          </>
                        )}
                      </button>
                    </div>
                    <pre className="p-4 rounded-lg bg-emerald-950/30 border border-emerald-500/30 text-emerald-200 text-xs overflow-x-auto">
                      <code>+ {selectedFinding.suggested_patch}</code>
                    </pre>
                  </div>
                </div>
              </div>
            ) : (
              <div className="h-full min-h-[240px] flex items-center justify-center rounded-xl bg-slate-900 border border-slate-800 text-slate-500 text-sm">
                Select a finding on the left to inspect its exploit walkthrough and patch.
              </div>
            )}
          </div>
        </section>
      </main>
    </div>
  );
}
