import assert from "node:assert/strict";
import { test } from "node:test";
import type { FindingState, RegisterEvent, SecurityRegister } from "./api";
import { checkTarget, cveUrl, isCve, registerRows } from "./register.ts";

const state = (s: Partial<FindingState>): FindingState => ({ status: "open", severity: "high", title: "t", fingerprint: "", evidence: "", first_seen: 1, last_seen: 1, ...s });
const ev = (finding: string, at: number, e: Partial<RegisterEvent>): RegisterEvent => ({ id: `${finding}${at}`, finding, at, device: "d", kind: "detected", before: "open", after: "open", ...e });

test("controllo automatico solo per le porte", () => {
  assert.deepEqual(checkTarget("net.data-port-exposed:3306"), { port: 3306, udp: false });
  assert.deepEqual(checkTarget("net.udp-amplification:161/udp"), { port: 161, udp: true });
  assert.equal(checkTarget("ssh.root-login"), null);
  assert.equal(checkTarget("container.privileged:web"), null);
});

test("stati mostrati, ordine e richiesta di nuova scansione", () => {
  const resolved = { method: { type: "check" as const, check: "port-bind:1" }, outcome: "resolved" as const };
  const rows = registerRows({
    scan: { scanned_at: 100 },
    findings: {
      a: state({ status: "fixed", severity: "critical" }),
      b: state({ fix_declared: true }),
      c: state({ severity: "info" }),
      d: state({ severity: "critical" }),
    },
    events: [
      ev("b", 150, { kind: "verified", verification: resolved }),
      ev("c", 50, { kind: "verified", verification: resolved }),
      ev("d", 90, { kind: "regressed", before: "fixed" }),
      ev("d", 120, { kind: "verified" }),
    ],
  } as unknown as SecurityRegister);
  assert.deepEqual(rows.map((r) => [r.id, r.status, r.rescan]), [
    ["d", "reopened", false],
    ["b", "declared", true],
    ["c", "open", false],
    ["a", "verified", false],
  ]);
});

test("CVE: riconoscimento, scheda e KEV in testa", () => {
  assert.ok(isCve("cve:CVE-2024-6387:openssh") && isCve("kernel.reboot-fixes-cves") && !isCve("ssh.root-login"));
  assert.equal(cveUrl("cve:CVE-2024-6387:openssh"), "https://osv.dev/vulnerability/CVE-2024-6387");
  const rows = registerRows({ scan: null, findings: { a: state({ severity: "critical" }), b: state({ severity: "info", kev: true }) }, events: [] } as unknown as SecurityRegister);
  assert.deepEqual(rows.map((r) => r.id), ["b", "a"]);
});
