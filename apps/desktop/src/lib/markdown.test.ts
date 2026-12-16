import { test } from "node:test";
import assert from "node:assert/strict";
import { MarkdownManager } from "@tiptap/markdown";
import { resolveExtensions } from "@tiptap/vue-3";
import { docExtensions } from "./markdown.ts";

const md = new MarkdownManager({ extensions: resolveExtensions(docExtensions()) });
const roundTrip = (s: string) => md.serialize(md.parse(s));

test("il markdown dei documenti sopravvive all'editor", () => {
  for (const s of [
    "# Titolo",
    "Testo **grassetto** e *corsivo* con `code` e [link](https://x.y) e ~~barrato~~.",
    "- uno\n- due\n  - annidato",
    "1. a\n2. b",
    "- [ ] da fare\n- [x] fatto",
    "> citazione",
    "---",
    "```bash\nssh root@host\n```",
    "![img](data:image/png;base64,AA)",
  ])
    assert.equal(roundTrip(s).trim(), s);
  assert.match(roundTrip("| a | b |\n|---|---|\n| 1 | 2 |"), /\| a +\| b +\|\n\| -+ \| -+ \|\n\| 1 +\| 2 +\|/);
});
