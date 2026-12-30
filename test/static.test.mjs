import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { root, demo, worker, AGENT_TOOLS } from "../.pi/extensions/reverse.ts";

mkdirSync(join(root, ".local"), { recursive: true });
const temp = mkdtempSync(join(root, ".local", "static-"));
const python = join(root, ".venv", "Scripts", "python.exe");

const call = (action, opts = {}, path = demo) => worker(action, path, JSON.stringify(opts));

test("peinfo returns compiler, PDB, TLS, imports with IAT addresses and exports", { skip: !demo }, async () => {
  const info = await call("peinfo");
  assert.equal(info.file, "TraceSample.exe");
  assert.equal(info.arch, "x64");
  assert.equal(info.format, "PE32+");
  assert.ok(info.imageBase > 0);
  assert.equal(info.entryVa, info.imageBase + info.entryRva);
  assert.ok(Array.isArray(info.protections) && info.protections.includes("DEP/NX"));
  assert.match(info.pdb.pdbPath, /TraceSample\.pdb$/);
  assert.ok(info.tlsCallbacks?.length >= 1);
  assert.ok(info.exceptionFunctions > 100);
  const kernel = info.imports.find((i) => i.name === "KERNEL32.dll");
  assert.ok(kernel);
  const sleep = kernel.symbols.find((s) => s.name === "Sleep");
  assert.ok(sleep);
  assert.equal(sleep.iat_va, info.imageBase + sleep.iat_rva);
  assert.ok(info.imports.some((i) => i.name === "USER32.dll" && i.symbols.some((s) => s.name === "GetSystemMetrics")));
});

test("strings searches ASCII and UTF-16LE strings with RVA and VA", { skip: !demo }, async () => {
  const ascii = await call("strings", { query: "pdb", limit: 10 });
  assert.equal(ascii.encoding, "all");
  const pdb = ascii.items.find((s) => s.text === "TraceSample.pdb");
  assert.ok(pdb, JSON.stringify(ascii));
  assert.equal(pdb.encoding, "ascii");
  assert.ok(pdb.rva > 0 && pdb.va > 0);
  const wide = await call("strings", { query: "TRACESAMPLE.PDB", encoding: "ascii" });
  assert.ok(wide.items.some((s) => s.text === "TraceSample.pdb"));
  const none = await call("strings", { query: "pdb", encoding: "utf16" });
  assert.equal(none.total, 0);

  // 覆盖层里的中文 UTF-16LE 字符串：没有区段 RVA，但可按内容搜索到。
  const dir = mkdtempSync(join(temp, "wide-"));
  const sample = join(dir, "Wide.exe");
  copyFileSync(demo, sample);
  const marker = "\u4e2d\u6587\u6807\u8bb0\u4e13\u7528";
  writeFileSync(sample, Buffer.concat([readFileSync(demo), Buffer.from(marker + "\0", "utf16le")]));
  const found = await call("strings", { query: "中文标记", encoding: "utf16", limit: 5 }, sample);
  assert.ok(found.items.some((s) => s.text === marker && s.encoding === "utf16le" && s.rva === null));
});

test("functions, disasm and xrefs read code and annotate imported APIs", { skip: !demo }, async () => {
  const funcs = await call("functions", { limit: 5 });
  assert.equal(funcs.source, "exception-directory");
  assert.ok(funcs.total > 100);
  assert.equal(funcs.functions.length, 5);
  assert.equal(funcs.truncated, true);
  const entry = funcs.functions.find((f) => f.rva === 0x1000);
  assert.ok(entry && entry.size > 0);
  const filtered = await call("functions", { query: "0x1000" });
  assert.ok(filtered.functions.some((f) => f.rva === 0x1000));

  const code = await call("disasm", { rva: 0x1000, function: true });
  assert.equal(code.start.rva, 0x1000);
  assert.equal(code.function.end_rva, entry.rva + entry.size);
  assert.equal(code.instructions[0].asm, "push rbp");
  const comments = code.instructions.map((i) => i.comment || "").join("\n");
  assert.match(comments, /USER32\.dll!GetSystemMetrics/);
  assert.match(comments, /KERNEL32\.dll!Sleep/);
  assert.equal(code.instructions.at(-1).asm, "ret");

  const head = await call("disasm", { rva: 0x1000, count: 2 });
  assert.equal(head.instructions.length, 2);
  assert.equal(head.truncated, true);
  await assert.rejects(() => call("disasm", { symbol: "NoSuchExport" }), /未找到导出符号/);
  await assert.rejects(() => call("disasm", { rva: 0x10 }), /不在可执行区段/);

  const xref = await call("xrefs", { target: "KERNEL32.dll!Sleep" });
  assert.equal(xref.matched, 2);
  assert.equal(xref.references[0].from_rva, 0x106c);
  assert.equal(xref.references[0].function.rva, 0x1000);
  assert.match(xref.references[0].asm, /call qword ptr/);
  const bare = await call("xrefs", { target: "Sleep" });
  assert.equal(bare.matched, 2);
  assert.ok(bare.target.vas.length >= 1);
  await assert.rejects(() => call("xrefs", { target: "KERNEL32.dll!NoSuchApi" }), /导入表中未找到/);
});

test("static research works on a companion DLL in the same directory and rejects path traversal", { skip: !demo }, async () => {
  const dir = mkdtempSync(join(temp, "pair-"));
  const sample = join(dir, "App.exe");
  const helper = join(dir, "Helper.dll");
  copyFileSync(demo, sample);
  writeFileSync(helper, Buffer.concat([readFileSync(demo), Buffer.from("HELPER_MARKER_1234\0", "ascii")]));
  const info = await call("peinfo", { file: "Helper.dll" }, sample);
  assert.equal(info.file, "Helper.dll");
  assert.equal(info.arch, "x64");
  const found = await call("strings", { file: "Helper.dll", query: "HELPER_MARKER" }, sample);
  assert.ok(found.items.some((s) => s.text.includes("HELPER_MARKER_1234")));
  const code = await call("disasm", { file: "Helper.dll", rva: 0x1000, count: 3 }, sample);
  assert.equal(code.file, "Helper.dll");
  writeFileSync(join(dir, "not-a-pe.txt"), "plain text");
  await assert.rejects(() => call("peinfo", { file: "../Helper.dll" }, sample), /不能包含路径/);
  await assert.rejects(() => call("peinfo", { file: "Missing.dll" }, sample), /不存在文件/);
  await assert.rejects(() => call("peinfo", { file: "not-a-pe.txt" }, sample), /只能分析/);
});

test("static research commands are available to the model only through full shell tools", { skip: !demo }, async () => {
  // 精简方案：不新增专用工具，模型通过已有的完整 shell（bash/powershell）执行 worker.py 命令。
  assert.deepEqual(
    AGENT_TOOLS.slice().sort(),
    ["bash", "edit", "find", "frida_inject", "frida_observe", "grep", "ls", "package_injector", "powershell", "read", "reverse_evidence", "write"],
  );
  assert.ok(!AGENT_TOOLS.includes("reverse_static"));
  // 用真实子进程模拟模型通过 shell 调用的方式（带空格的样本路径、UTF-8 JSON 参数）。
  const dir = mkdtempSync(join(temp, "shell path "));
  const sample = join(dir, "My Sample.exe");
  copyFileSync(demo, sample);
  const run = spawnSync(python, ["-I", join(root, "worker.py"), "disasm", sample, JSON.stringify({ rva: "0x1000", count: 25 })], {
    cwd: root,
    encoding: "utf8",
  });
  assert.equal(run.status, 0, run.stderr);
  const payload = JSON.parse(run.stdout);
  assert.ok(payload.result);
  assert.match(payload.result.instructions.map((i) => i.comment || "").join("\n"), /USER32\.dll!GetSystemMetrics/);
  const xref = spawnSync(python, ["-I", join(root, "worker.py"), "xrefs", sample, JSON.stringify({ target: "KERNEL32.dll!Sleep" })], {
    cwd: root,
    encoding: "utf8",
  });
  const found = JSON.parse(xref.stdout);
  assert.equal(found.result.references[0].function.rva, 0x1000);
  const bad = spawnSync(python, ["-I", join(root, "worker.py"), "disasm", sample, "{not json"], { cwd: root, encoding: "utf8" });
  assert.equal(bad.status, 0);
  assert.match(JSON.parse(bad.stdout).error, /参数格式无效/);
});
