import { companyScopeRecordFields } from "./company-scope.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("company scope records derive canonical domains and IPv4 CIDR bounds", () => {
  const domain = companyScopeRecordFields({ kind: "domain", value: "https://WWW.ACME.COM/path" }, "company00000001");
  assert.equal(domain.domain, "www.acme.com");
  assert.equal(domain.ip_family, 0);

  const cidr = companyScopeRecordFields({ kind: "cidr", value: "203.0.113.9/24" }, "company00000001", "evidence");
  assert.equal(cidr.kind, "cidr");
  assert.equal(cidr.net, "203.0.113.0/24");
  assert.equal(cidr.ip_family, 4);
  assert.equal(cidr.net_start, "000000000000000000000000cb007100");
  assert.equal(cidr.net_end, "000000000000000000000000cb0071ff");
  assert.equal(cidr.reason, "evidence");
});

test("company scope records derive canonical IPv6 bounds", () => {
  const ip = companyScopeRecordFields({ kind: "ip", value: "2001:0db8::1" }, "company00000001");
  assert.equal(ip.net, "2001:db8::1/128");
  assert.equal(ip.ip_family, 6);
  assert.equal(ip.net_start, ip.net_end);
  assert.equal(ip.net_start.length, 32);
});
