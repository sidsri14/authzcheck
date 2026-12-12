import test from "node:test";
import assert from "node:assert/strict";
import {
  auditText,
  countBySeverity,
  scoreOf,
  formatReport,
  ruleSummary,
} from "../src/index.js";

const ids = (text) => auditText(text).findings.map((f) => f.rule).sort();
const hit = (text, id) => ids(text).filter((r) => r === id).length;

const clean = () => `app.get('/orders/:id', requireAuth, async (req, res) => {
  const order = await Order.findOne({ _id: req.params.id, ownerId: req.user.id });
  if (!order) return res.status(404).send();
  res.json(order);
});`;

test("a guarded route produces no findings", () => {
  const report = auditText(clean());
  assert.equal(report.findings.length, 0, JSON.stringify(report.findings));
  assert.equal(report.score, 100);
  assert.equal(report.pass, true);
});

test("A001 flags wildcard roles", () => {
  assert.equal(hit(`if (roles.includes("*")) allow();`, "A001"), 1);
  assert.equal(hit(clean(), "A001"), 0);
});

test("A002 flags bare findById on request input", () => {
  assert.equal(hit(`const o = await Order.findById(req.params.id);`, "A002"), 1);
  assert.equal(hit(clean(), "A002"), 0);
});

test("A003 flags unguarded admin routes", () => {
  assert.equal(hit(`app.get("/admin/users", async (req, res) => {});`, "A003"), 1);
  assert.equal(hit(`app.get("/admin/users", requireAdmin, async (req, res) => {});`, "A003"), 0);
});

test("A004 flags deletes trusting URL id", () => {
  assert.equal(hit(`await Order.deleteOne({ _id: req.params.id });`, "A004"), 1);
  assert.equal(hit(clean(), "A004"), 0);
});

test("A005 flags hand-rolled isAdmin", () => {
  assert.equal(hit(`if (req.user.isAdmin === true) next();`, "A005"), 1);
  assert.equal(hit(clean(), "A005"), 0);
});

test("A006 flags deletes missing the owner filter", () => {
  const t = `const a = await Doc.findOne({ _id: id, ownerId: uid });\nawait Doc.deleteOne({ _id: other });`;
  assert.equal(hit(t, "A006"), 1);
  assert.equal(hit(clean(), "A006"), 0);
});

test("A007 flags string role compares", () => {
  assert.equal(hit(`if (req.user.role === "admin") next();`, "A007"), 1);
  assert.equal(hit(clean(), "A007"), 0);
});

test("A008 flags self-declared examples", () => {
  assert.equal(hit(`// EXAMPLE ONLY - DO NOT USE`, "A008"), 1);
  assert.equal(hit(clean(), "A008"), 0);
});

test("one file can raise several findings", () => {
  const bad = `app.get("/admin/users", async (req, res) => {});\nconst o = await Order.findById(req.params.id);\n// EXAMPLE ONLY - DO NOT USE`;
  const report = auditText(bad);
  const rules = report.findings.map((f) => f.rule).sort();
  assert.ok(rules.includes("A002"));
  assert.ok(rules.includes("A003"));
  assert.ok(rules.includes("A008"));
  assert.equal(report.pass, false);
});

test("scoring and counts follow severity weights", () => {
  assert.equal(scoreOf([]), 100);
  assert.equal(scoreOf([{ severity: "high" }]), 90);
  assert.deepEqual(countBySeverity([{ severity: "medium" }, { severity: "low" }]), { high: 0, medium: 1, low: 1 });
});

test("formatReport names the rule and the fix", () => {
  const text = formatReport(auditText(`if (roles.includes("*")) allow();`));
  assert.match(text, /A001/);
  assert.match(text, /fix:/);
});

test("ruleSummary lists eight rules in order", () => {
  const rules = ruleSummary();
  assert.equal(rules.length, 8);
  assert.deepEqual(rules.map((r) => r.id), ["A001", "A002", "A003", "A004", "A005", "A006", "A007", "A008"]);
});

test("invalid input throws", () => {
  assert.throws(() => auditText(42), TypeError);
  assert.throws(() => auditText(null), TypeError);
});
