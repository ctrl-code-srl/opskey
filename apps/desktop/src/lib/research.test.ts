import assert from "node:assert/strict";
import { test } from "node:test";
import type { ResearchInput } from "./api.ts";
import { confirmText, researchKey, sentFields } from "./research.ts";

const input: ResearchInput = {
  name: "nginx", product: "nginx", version: "1.18.0", branch: "1.18", provenance: "distro", distribution: "ubuntu", release: "22.04",
  support_state: "supported", support_until: null, latest_in_branch: null, latest_branch: null, cve_count: 0, cve_ids: ["CVE-2024-1234"],
};

test("la conferma elenca ogni campo inviato", () => {
  const lines = sentFields(input);
  assert.equal(lines.length, Object.keys(input).length);
  assert.ok(lines.includes("CVE note (numero): 0"));
  assert.ok(lines.includes("supporto fino al: —"));
  assert.match(confirmText("anthropic", input), /cercherà sul web/);
  assert.match(confirmText("local", input), /non cerca sul web/);
  assert.notEqual(researchKey("a", "nginx", "1"), researchKey("a", "nginx", "2"));
});
