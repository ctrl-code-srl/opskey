import { test } from "node:test";
import assert from "node:assert/strict";
import type { ComponentCard } from "./api.ts";
import { cveText, latestText, supportText } from "./componentCard.ts";

const card = (over: Partial<ComponentCard>): ComponentCard => ({
  id: "php",
  name: "PHP",
  version: "8.2.26",
  package: null,
  provenance: { kind: "distro", evidence: "" },
  product: "php",
  branch: "8.2",
  support: { basis: "distribution", product: "os:debian", cycle: "12", state: "supported", until: "2028-06-30", active_until: null },
  latest_in_branch: null,
  latest_branch: null,
  cves: { state: "counted", count: 2, fixed: "8.2.26-1~deb12u2", findings: [] },
  actions: [],
  ...over,
});

test("supporto: distribuzione e progetto", () => {
  assert.equal(supportText(card({})), "supportato fino al 2028-06-30 (segue debian 12)");
  assert.equal(
    supportText(card({ support: { basis: "upstream", product: "php", cycle: "7.4", state: "eol", until: "2022-11-28", active_until: null } })),
    "fuori supporto dal 2022-11-28 (ramo 7.4)",
  );
  assert.equal(supportText(card({ support: { basis: "none", product: "", cycle: null, state: "unknown", until: null, active_until: null } })), "supporto non noto");
});

test("CVE: un componente di terzi non è mai 'nessuna CVE'", () => {
  assert.equal(cveText(card({ cves: { state: "not_covered", reason: "x" } })), "CVE: non coperto");
  assert.equal(cveText(card({})), "CVE note: 2 · corrette in 8.2.26-1~deb12u2");
});

test("ultima versione", () => {
  assert.equal(latestText(card({ latest_in_branch: "8.2.30", latest_branch: "8.5" })), "ultima del ramo 8.2.30 · ramo più recente 8.5");
  assert.equal(latestText(card({ latest_branch: "8.2" })), "");
});
