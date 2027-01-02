import { readFileSync } from "node:fs";
import { SentinelClient } from "../../sdks/typescript/index.ts";

const {url, token, cases} = JSON.parse(readFileSync(0, "utf8"));
const client = new SentinelClient(url, token);
console.log(JSON.stringify(await client.checkPolicy(cases)));
