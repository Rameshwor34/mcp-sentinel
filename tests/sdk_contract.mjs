import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { once } from "node:events";
import assert from "node:assert/strict";
import { SentinelClient } from "../sdks/typescript/index.ts";
const data = JSON.parse(readFileSync(new URL("../docs/openapi.json", import.meta.url)));
let count = 0;
globalThis.fetch = async url => {
  const path = new URL(url).pathname;
  const response = data.paths[path].get.responses["200"].content["application/json"].example;
  if (path !== "/api/events") return Response.json(response);
  count += 1;
  return Response.json(count === 1 ? { events:[{seq:2}],next_before:2 } : {events:[{seq:1}]});
};
const client = new SentinelClient();
assert.equal((await client.health()).status,"ok");
assert.equal((await client.verifyAudit()).valid,true);
assert.equal((await client.enterpriseStatus()).compliance_frameworks,15);
assert.equal((await client.cisoKpi()).total_calls,0);
assert.equal((await client.complianceCrosswalk()).frameworks_covered,15);
const events = [];
for await (const row of client.events(1)) events.push(row.seq);
assert.deepEqual(events,[2,1]);

const route = "/api/policy/check";
const op = data.paths[route].post;
const examples = op.requestBody.content["application/json"].example;
const report = op.responses["200"].content["application/json"].example;
const token = "fixture-" + "x".repeat(32);
const deliveries = [];
const local = createServer(async (req, res) => {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  deliveries.push({
    method: req.method,
    path: req.url,
    authenticated: req.headers.authorization === "Bearer " + token,
    type: req.headers["content-type"],
    body: JSON.parse(Buffer.concat(chunks).toString("utf8")),
  });
  if (deliveries.length === 1) {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(report));
  } else if (deliveries.length === 2) {
    res.writeHead(307, { Location: "/unexpected" });
    res.end();
  } else if (deliveries.length === 3) {
    res.writeHead(503);
    res.end("notes.md");
  } else {
    res.end(JSON.stringify({ok:true}));
  }
});
local.listen(0, "127.0.0.1");
await once(local, "listening");
try {
  const base = "http://localhost:" + local.address().port;
  const sdk = new SentinelClient(base,token);
  assert.deepEqual(await sdk.checkPolicy(examples),report);
  await assert.rejects(sdk.checkPolicy(examples), {message:"MCP Sentinel HTTP 307"});
  await assert.rejects(sdk.checkPolicy(examples), {message:"MCP Sentinel HTTP 503"});
  await assert.rejects(sdk.checkPolicy(examples), /Invalid policy response/);
  await assert.rejects(new SentinelClient(base).checkPolicy(examples), /Operator token/);
  for (const url of ["http://localhost.invalid","http://127.0.0.1@example.invalid",base+"/other",base+"?bad"]) {
    await assert.rejects(new SentinelClient(url,token).checkPolicy(examples), /loopback/);
  }
  for (const cases of [[],Array(501).fill(examples[0]),[{v:NaN}],[{v:"x".repeat(1048576)}]]) {
    await assert.rejects(sdk.checkPolicy(cases), /policy cases/i);
  }
  assert.equal(deliveries.length,4);
  for (const entry of deliveries) {
    assert.deepEqual(entry,{method:"POST",path:route,authenticated:true,type:"application/json",body:examples});
  }
} finally {
  local.close();
  await once(local, "close");
}
