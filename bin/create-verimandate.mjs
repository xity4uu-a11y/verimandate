#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";

const args = process.argv.slice(2);
const dirIdx = args.indexOf("--dir");
const targetDir = path.resolve(dirIdx >= 0 && args[dirIdx + 1] ? args[dirIdx + 1] : "./verimandate-workspace");

fs.mkdirSync(path.join(targetDir, "mandates"), { recursive: true });
fs.mkdirSync(path.join(targetDir, "flight-logs"), { recursive: true });

const starterConfig = {
  workspace: "verimandate",
  version: "1.0.0",
  default_policy: "mcp-lethal-trifecta-strict",
  studio_addr: "127.0.0.1:4780",
  flight_logs_dir: "./flight-logs",
  notes: "Run `verimandate serve` to open the Forensic Studio or `verimandate wrap -- <mcp-server>` to guard any MCP server."
};

fs.writeFileSync(
  path.join(targetDir, "verimandate.config.json"),
  JSON.stringify(starterConfig, null, 2) + "\n",
  "utf8"
);

console.log(`Initialized Verimandate workspace at ${targetDir}`);
console.log("Next steps:");
console.log("  1. verimandate simulate --out flight-logs/redteam.vmbox.json");
console.log("  2. verimandate verify flight-logs/redteam.vmbox.json");
console.log("  3. verimandate serve --addr 127.0.0.1:4780");
