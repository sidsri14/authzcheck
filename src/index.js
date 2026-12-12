// Audit code text for the authorization mistakes that become IDORs and
// privilege escalations.
//
// Authz fails in boring, repeatable ways: a wildcard role check that matches
// everyone, a findById with no owner filter, an /admin route with no guard
// middleware, a delete/update that trusts the id from the URL, and a
// hand-rolled isAdmin flag on the user object.
//
// It reads text with line-scoped regexes — no parser, no data-flow, no
// runtime. A nearby ownership check, guard, or exempt marker suppresses the
// finding. The README says so plainly: a clean report means "no obvious
// authz hole", not "authorization is correct".
//

const WEIGHT = { high: 10, medium: 5, low: 2 };

const linesWith = (text, re) => {
  const hits = [];
  text.split(/\r?\n/).forEach((line, i) => {
    try {
      if (re.test(line)) hits.push(i + 1);
    } catch { /* ignore */ }
  });
  return hits;
};

const textLine = (text, n) => String(text).split(/\r?\n/)[n - 1] || "";
const commentLine = (line) => /^\s*(#|\/\/)/.test(line) || /authzcheck:ignore|intentional|exempt|allowlist/i.test(line);
const guarded = (line) => /ownerId|owner_id|createdBy|created_by|userId\s*===|user\.id|requireRole|requireAuth|@RequiresRoles|authorize\(|can\(|policy/i.test(line);

export const RULES = [
  {
    id: "A001",
    severity: "high",
    title: "Wildcard role check",
    test(ctx) {
      const lines = linesWith(ctx.text, /role[s]?\s*\.?\s*(===?|includes?|in\b)[^;{]*["']\*["']/i);
      const lines2 = linesWith(ctx.text, /hasRole\s*\(\s*["']\*["']\s*\)|@Roles\s*\(\s*["']\*["']/i);
      const all = [...new Set([...lines, ...lines2])].filter((n) => !commentLine(textLine(ctx.text, n)));
      return all.length ? `line(s) ${all.slice(0, 6).join(", ")}` : null;
    },
    fix: "Enumerate the roles explicitly; \"*\" matches every authenticated user including ones that should never pass.",
  },
  {
    id: "A002",
    severity: "high",
    title: "findById without an owner filter",
    test(ctx) {
      const lines = linesWith(ctx.text, /findById\s*\(\s*req\.(params|query|body)/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)) && !guarded(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Scope the lookup to the caller (findOne({_id, ownerId: req.user.id})); a bare findById(id) is an IDOR.",
  },
  {
    id: "A003",
    severity: "high",
    title: "Admin route without guard middleware",
    test(ctx) {
      const routes = [];
      ctx.text.split(/\r?\n/).forEach((line, i) => {
        if (/\.(get|post|put|patch|delete|use)\s*\(\s*["']\/(admin|internal|manage)/i.test(line)) routes.push(i + 1);
      });
      const real = routes.filter((n) => !commentLine(textLine(ctx.text, n)) && !/requireAdmin|isAdmin|adminOnly|requireRole|auth/i.test(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Put an admin guard in the route chain (app.get('/admin/...', requireAdmin, ...)); a path prefix is not access control.",
  },
  {
    id: "A004",
    severity: "medium",
    title: "Delete/update trusts URL id",
    test(ctx) {
      const lines = linesWith(ctx.text, /\.(deleteOne|deleteMany|findByIdAndDelete|findByIdAndUpdate|updateOne)\s*\(\s*\{?\s*_?id\s*:\s*req\.(params|query|body)/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)) && !guarded(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Add the owner to the filter ({_id, ownerId}) or load-then-authorize; trusting req.params.id alone lets anyone mutate anyone's rows.",
  },
  {
    id: "A005",
    severity: "medium",
    title: "Hand-rolled isAdmin flag",
    test(ctx) {
      const lines = linesWith(ctx.text, /req\.(user|body)\.isAdmin\s*===?\s*true|user\.isAdmin\s*=/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Derive admin rights server-side from a trusted role store per request; a client-settable isAdmin flag is privilege escalation with one request.",
  },
  {
    id: "A006",
    severity: "medium",
    title: "Ownership check only on some routes",
    test(ctx) {
      const hasOwner = /ownerId|createdBy/i.test(ctx.text);
      if (!hasOwner) return null;
      if (!/delete|remove/i.test(ctx.text)) return null;
      const del = linesWith(ctx.text, /\.(deleteOne|deleteMany|findByIdAndDelete|remove)\s*\(/i);
      const guardedDel = del.filter((n) => guarded(textLine(ctx.text, n)));
      if (guardedDel.length === del.length) return null;
      const unguarded = del.filter((n) => !guarded(textLine(ctx.text, n)));
      return unguarded.length ? `line(s) ${unguarded.slice(0, 6).join(", ")} (delete without owner filter)` : null;
    },
    fix: "Apply the ownership check on every mutating path, especially deletes; one unguarded route voids the guarded ones.",
  },
  {
    id: "A007",
    severity: "low",
    title: "Role compared as plain string",
    test(ctx) {
      const lines = linesWith(ctx.text, /req\.user\.role\s*===?\s*["']/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Centralize role checks (middleware/policy helper); scattered string compares drift and rot silently.",
  },
  {
    id: "A008",
    severity: "low",
    title: "Example marker suggests fixture, not live code",
    test(ctx) {
      if (/EXAMPLE ONLY|FOR EXAMPLE|FAKE|TEST ONLY|DO NOT USE|SAMPLE (AUTH|APP)/i.test(ctx.text)) return "file declares itself an example";
      return null;
    },
    fix: "Confirm before ignoring: examples copy-pasted into services keep live-looking holes that tests never exercise.",
  },
];

export function auditText(text) {
  if (typeof text !== "string") throw new TypeError("text must be a string");
  const ctx = { text };
  const findings = [];
  for (const rule of RULES) {
    let message = null;
    try {
      message = rule.test(ctx);
    } catch {
      message = null;
    }
    if (message) findings.push({ rule: rule.id, severity: rule.severity, title: rule.title, message, fix: rule.fix });
  }
  return {
    schema: "authzcheck/report/v1",
    lines: text.split(/\r?\n/).length,
    findings,
    counts: countBySeverity(findings),
    score: scoreOf(findings),
    pass: findings.every((f) => f.severity !== "high"),
  };
}

export function countBySeverity(findings) {
  const counts = { high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] ?? 0) + 1;
  return counts;
}

export function scoreOf(findings) {
  const penalty = findings.reduce((sum, f) => sum + (WEIGHT[f.severity] ?? 0), 0);
  return Math.max(0, 100 - penalty);
}

export function formatReport(report) {
  const lines = [
    `authzcheck ${report.schema} lines=${report.lines}`,
    `score=${report.score} high=${report.counts.high} medium=${report.counts.medium} low=${report.counts.low} pass=${report.pass}`,
  ];
  for (const f of report.findings) {
    lines.push(`${f.severity.toUpperCase()} ${f.rule} ${f.title}`);
    lines.push(`  why: ${f.message}`);
    lines.push(`  fix: ${f.fix}`);
  }
  if (report.findings.length === 0) lines.push("no findings");
  return lines.join("\n");
}

export function ruleSummary() {
  return RULES.map((r) => ({ id: r.id, severity: r.severity, title: r.title }));
}
