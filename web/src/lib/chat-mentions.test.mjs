import { activeMention, mentionSearch, mentionToken, selectedMentions } from "./chat-mentions.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("mention trigger supports Chinese text and cursor placement without hijacking email", () => {
  assert.equal(activeMention("user@example.com", 16), null);
  assert.equal(activeMention("已选 @[Finding#abc123def456ghi X]", 25), null);
  assert.deepEqual(activeMention("查看@标题 后面的文字", 5), { start: 2, end: 5, query: "标题" });
  assert.equal(activeMention("@标题\n下一行", 8), null);
});

test("categories, aliases, IP and keyword search", () => {
  assert.equal(mentionSearch("").categories.length, 9);
  assert.equal(mentionSearch("Fin").categories[0].kind, "finding");
  assert.equal(mentionSearch("finding").kind, "finding");
  assert.equal(mentionSearch("finding SQL注入").query, "SQL注入");
  assert.equal(mentionSearch("ip 192.0.2.1").kind, "ip");
  assert.equal(mentionSearch("endpoint GET /api").query, "GET /api");
  assert.equal(mentionSearch("acme.com").kind, "");
});

test("tokens roundtrip labels with 15-char PocketBase ids and removing one reference preserves its neighbors", () => {
  const first = mentionToken({ kind: "finding", id: "abc123def456ghi", label: "标题[1]\n描述" });
  const second = mentionToken({ kind: "ip", id: "1920aabbccddee0", label: "192.0.2.1" });
  const value = `分析 ${first} 和 ${second}`;
  const selected = selectedMentions(value);
  assert.equal(selected.length, 2);
  assert.equal(selected[0].label, "Finding #abc123def456ghi · 标题(1) 描述");
  const next = value.slice(0, selected[0].start) + value.slice(selected[0].start + selected[0].token.length);
  assert.equal(selectedMentions(next)[0].token, second);
});

test("selected mentions reject legacy numeric ids", () => {
  assert.equal(selectedMentions("@[Finding#12 Title]").length, 0);
  assert.equal(selectedMentions("@[Finding#abc123def456ghi Title]").length, 1);
});
