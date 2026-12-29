// 第四阶段 · DLL 生成：把固定的比较规则编译为独立测试程序引用的托管类库。
// 类库只读取数据文件并返回结果，不加载进被分析程序；AI 只提供用例数据。
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { statusLabels, type CheckKind, type TestResult, type TestStatus } from "./testing.ts";

export type DllCandidate = { id: string; title: string; kind: CheckKind; evidence: string[]; module?: string };

export function findCompiler(): string | null {
  if (process.platform !== "win32") return null;
  for (const folder of ["Framework64", "Framework"]) {
    const candidate = join(
      process.env.SystemRoot || "C:\\Windows",
      "Microsoft.NET",
      folder,
      "v4.0.30319",
      "csc.exe",
    );
    if (existsSync(candidate)) return candidate;
  }
  return null;
}

const CHECKER_SOURCE = String.raw`using System;
using System.Collections.Generic;
using System.Globalization;
using System.Web.Script.Serialization;

namespace TracePi.Checks
{
    // Fixed comparison rules. Referenced by an independent test program and
    // never loaded into the analyzed application.
    public static class Checker
    {
        static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = 16777216 };

        public static string Run(string recordJson, string candidatesJson)
        {
            var record = (Dictionary<string, object>)Json.DeserializeObject(recordJson);
            var raw = Json.DeserializeObject(candidatesJson) as object[];
            var results = new List<Dictionary<string, object>>();
            if (raw != null)
            {
                foreach (var item in raw)
                {
                    var candidate = item as Dictionary<string, object>;
                    if (candidate != null) results.Add(Evaluate(candidate, record));
                }
            }
            return Json.Serialize(results);
        }

        static string Str(object value)
        {
            return value == null ? null : Convert.ToString(value, CultureInfo.InvariantCulture);
        }

        static string NumText(object value)
        {
            double d = Convert.ToDouble(value, CultureInfo.InvariantCulture);
            if (Math.Floor(d) == d && Math.Abs(d) < 1000000000000000d) return ((long)d).ToString(CultureInfo.InvariantCulture);
            return d.ToString("R", CultureInfo.InvariantCulture);
        }

        static List<string> StrList(object value)
        {
            var list = new List<string>();
            var items = value as object[];
            if (items != null) foreach (var item in items) if (item != null) list.Add(Str(item));
            return list;
        }

        static bool HasModules(Dictionary<string, object> shot)
        {
            return shot != null && shot.ContainsKey("modules") && shot["modules"] is object[];
        }

        static string ListText(List<string> items)
        {
            int cap = 16;
            var shown = string.Join("、", items.GetRange(0, Math.Min(cap, items.Count)).ToArray());
            return items.Count > cap ? shown + " 等 " + items.Count + " 个" : shown;
        }

        static Dictionary<string, object> Result(string status, string expected, string actual, string limitations, List<string> evidence)
        {
            return new Dictionary<string, object> {
                { "status", status }, { "expected", expected }, { "actual", actual },
                { "limitations", limitations }, { "evidence", new List<string>(evidence) }
            };
        }

        static void AddRefs(List<string> evidence, string[] refs)
        {
            foreach (var r in refs) if (!evidence.Contains(r)) evidence.Add(r);
        }

        static Dictionary<string, object> Evaluate(Dictionary<string, object> cand, Dictionary<string, object> record)
        {
            string kind = Str(cand.ContainsKey("kind") ? cand["kind"] : null);
            string id = Str(cand.ContainsKey("id") ? cand["id"] : null);
            var evidence = new List<string>();
            foreach (var e in StrList(cand.ContainsKey("evidence") ? cand["evidence"] : null))
                if (!evidence.Contains(e)) evidence.Add(e);
            var first = record.ContainsKey("first") ? record["first"] as Dictionary<string, object> : null;
            var last = record.ContainsKey("last") ? record["last"] as Dictionary<string, object> : null;
            bool spawn = Str(record["mode"]) == "spawn";
            string labelFirst = spawn ? "恢复前" : "第一次";
            string labelSecond = spawn ? "恢复后" : "第二次";
            Dictionary<string, object> outcome = null;

            if (kind == "architecture_match")
            {
                AddRefs(evidence, new[] { "S1", "D1" });
                string sArch = Str(record["arch"]);
                string rArch = first != null && first.ContainsKey("arch") ? Str(first["arch"]) : null;
                if (first == null || string.IsNullOrEmpty(sArch) || string.IsNullOrEmpty(rArch))
                    outcome = Result("insufficient", "静态架构与运行架构一致", "缺少静态或运行架构字段", "缺少字段时无法核对，记为证据不足。", evidence);
                else
                    outcome = Result(string.Equals(sArch, rArch, StringComparison.OrdinalIgnoreCase) ? "pass" : "diff",
                        "静态架构 " + sArch, "运行架构 " + rArch,
                        "仅比较架构字段；不一致时需考虑 WOW64、托管宿主或模拟层。", evidence);
            }
            else if (kind == "image_match")
            {
                AddRefs(evidence, new[] { "S1", "D1" });
                if (first == null || !first.ContainsKey("image") || first["image"] == null || !record.ContainsKey("image") || record["image"] == null)
                    outcome = Result("insufficient", "静态映像大小与运行映像一致", "缺少静态或运行映像大小字段", "缺少字段时无法核对，记为证据不足。", evidence);
                else
                {
                    bool same = Convert.ToDouble(record["image"], CultureInfo.InvariantCulture) == Convert.ToDouble(first["image"], CultureInfo.InvariantCulture);
                    outcome = Result(same ? "pass" : "diff",
                        "静态映像 " + NumText(record["image"]) + " 字节",
                        "运行映像 " + NumText(first["image"]) + " 字节",
                        "映像大小差异仅为观察结果，不单独证明篡改、加壳或注入。", evidence);
                }
            }
            else if (kind == "module_presence")
            {
                AddRefs(evidence, last != null ? new[] { "S2", "D1", "D2" } : new[] { "S2", "D1" });
                var imports = StrList(record["imports"]);
                var names = new List<string>();
                bool single = cand.ContainsKey("module") && cand["module"] != null && Str(cand["module"]) != "";
                if (single)
                {
                    string wanted = Str(cand["module"]).ToLowerInvariant();
                    string hit = null;
                    foreach (var name in imports) if (name != null && name.ToLowerInvariant() == wanted) { hit = name; break; }
                    if (hit == null)
                        outcome = Result("insufficient", "静态导入库出现在运行快照中", "指定的模块不在当前任务的静态导入库中", "无法核对未声明的导入库。", evidence);
                    else names.Add(hit);
                }
                else
                {
                    var seen = new HashSet<string>();
                    foreach (var name in imports)
                    {
                        if (name == null) continue;
                        string key = name.ToLowerInvariant();
                        if (seen.Add(key)) names.Add(name);
                    }
                }
                if (outcome == null && !HasModules(first))
                    outcome = Result("insufficient", "静态导入库出现在运行快照中", "缺少 D1 模块列表", "缺少首次快照时无法核对模块出现情况。", evidence);
                if (outcome == null && names.Count == 0)
                    outcome = Result("insufficient", "静态导入库出现在运行快照中", "静态导入表为空", "没有可核对的导入库名。", evidence);
                if (outcome == null)
                {
                    var firstSet = new HashSet<string>();
                    foreach (var m in StrList(first["modules"])) firstSet.Add(m.ToLowerInvariant());
                    bool lastAvailable = HasModules(last);
                    var lastSet = new HashSet<string>();
                    if (lastAvailable) foreach (var m in StrList(last["modules"])) lastSet.Add(m.ToLowerInvariant());
                    var missNames = new List<string>();
                    int firstHits = 0, lastHits = 0;
                    bool onlyFirstHit = false, onlyLastHit = false;
                    foreach (var name in names)
                    {
                        string key = name.ToLowerInvariant();
                        bool fh = firstSet.Contains(key);
                        bool lh = lastAvailable && lastSet.Contains(key);
                        if (fh) firstHits++;
                        if (lh) lastHits++;
                        if (!(fh || lh)) missNames.Add(name);
                        if (names.Count == 1) { onlyFirstHit = fh; onlyLastHit = lh; }
                    }
                    string status = missNames.Count == 0 ? "pass" : "diff";
                    string actual;
                    if (names.Count == 1)
                    {
                        actual = names[0] + "：" + labelFirst + (onlyFirstHit ? "出现" : "未出现") +
                            (lastAvailable ? "，" + labelSecond + (onlyLastHit ? "出现" : "未出现") : "；缺少" + labelSecond);
                    }
                    else
                    {
                        actual = "共 " + names.Count + " 个导入库：" + labelFirst + "命中 " + firstHits + " 个" +
                            (lastAvailable ? "，" + labelSecond + "命中 " + lastHits + " 个" : "（缺少" + labelSecond + "）") +
                            (missNames.Count > 0 ? "；未出现：" + ListText(missNames) : "；全部出现");
                    }
                    outcome = Result(status, "静态导入库出现在运行快照中", actual,
                        "仅说明该模块在采样时刻是否出现在模块列表中，不能证明函数被调用；采样间隙可能遗漏。", evidence);
                }
            }
            else if (kind == "module_diff")
            {
                AddRefs(evidence, last != null ? new[] { "D1", "D2" } : new[] { "D1" });
                if (!HasModules(first))
                    outcome = Result("insufficient", "两次快照的模块集合一致", "缺少 D1 模块列表", "缺少首次快照时无法比较差异。", evidence);
                else if (!HasModules(last))
                    outcome = Result("insufficient", "两次快照的模块集合一致", "缺少" + labelSecond + "（D2），不把缺失当作空集合，无法比较差异", "D2 缺失时禁用差异判定，仅说明证据不足。", evidence);
                else
                {
                    var firstSet = new HashSet<string>();
                    foreach (var m in StrList(first["modules"])) firstSet.Add(m.ToLowerInvariant());
                    var lastSet = new HashSet<string>();
                    foreach (var m in StrList(last["modules"])) lastSet.Add(m.ToLowerInvariant());
                    var onlyFirst = new List<string>();
                    var seen1 = new HashSet<string>();
                    foreach (var m in StrList(first["modules"]))
                    {
                        string key = m.ToLowerInvariant();
                        if (!lastSet.Contains(key) && seen1.Add(key)) onlyFirst.Add(m);
                    }
                    var onlyLast = new List<string>();
                    var seen2 = new HashSet<string>();
                    foreach (var m in StrList(last["modules"]))
                    {
                        string key = m.ToLowerInvariant();
                        if (!firstSet.Contains(key) && seen2.Add(key)) onlyLast.Add(m);
                    }
                    bool same = onlyFirst.Count == 0 && onlyLast.Count == 0;
                    string actual = same ? "两次快照的模块集合一致"
                        : "仅" + labelFirst + "出现：" + (onlyFirst.Count > 0 ? ListText(onlyFirst) : "无") +
                          "；仅" + labelSecond + "出现：" + (onlyLast.Count > 0 ? ListText(onlyLast) : "无");
                    outcome = Result(same ? "pass" : "diff", "两次快照的模块集合一致", actual,
                        "仅列出这两次快照各自独有的模块，只说明快照差异，不能把不再出现直接解释为已卸载；采样间隙内的变化可能遗漏。", evidence);
                }
            }
            else
            {
                outcome = Result("insufficient", "—", "未知的检查类型", "仅接受预先定义的检查类型。", evidence);
            }
            outcome["id"] = id;
            return outcome;
        }
    }
}
`;

const RUNNER_SOURCE = String.raw`using System;
using System.IO;
using System.Text;
using TracePi.Checks;

namespace TracePi.Runner
{
    // Independent test program: reads a stored record and candidate cases,
    // calls the managed TracePiChecks class library and writes the results.
    static class Program
    {
        static int Main(string[] args)
        {
            if (args.Length < 3)
            {
                Console.Error.WriteLine("usage: TracePiTestRunner <record.json> <cases.json> <result.json>");
                return 2;
            }
            string record = File.ReadAllText(args[0], Encoding.UTF8);
            string cases = File.ReadAllText(args[1], Encoding.UTF8);
            string result = Checker.Run(record, cases);
            File.WriteAllText(args[2], result, new UTF8Encoding(false));
            return 0;
        }
    }
}
`;

export type DllOutcome =
  | {
      ok: true;
      dll: string;
      runner: string;
      dllSha: string;
      dllBytes: number;
      runnerSha: string;
      runnerBytes: number;
      compiler: string;
      output: string;
      results: any[];
    }
  | { ok: false; error: string; output: string };

function sha256(path: string) {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function runCompiler(csc: string, args: string[], cwd: string) {
  const r = spawnSync(csc, args, { cwd, encoding: "utf8", windowsHide: true, timeout: 90000 });
  const output = [r.stdout ?? "", r.stderr ?? "", r.error ? String(r.error) : ""].join("").trim();
  return { ok: r.status === 0, output: output.slice(0, 4000), status: r.status };
}

// Compile the fixed rules into a managed class library plus the independent
// runner, then execute the runner over the stored data files.
export function buildDll(dir: string, record: unknown, candidates: DllCandidate[]): DllOutcome {
  const csc = findCompiler();
  if (!csc) return { ok: false, error: "未找到 .NET Framework 编译器 csc.exe，无法生成托管 DLL。", output: "" };
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "TracePiChecks.cs"), CHECKER_SOURCE, "utf8");
  writeFileSync(join(dir, "TracePiTestRunner.cs"), RUNNER_SOURCE, "utf8");
  writeFileSync(join(dir, "record.json"), JSON.stringify(record, null, 2), "utf8");
  writeFileSync(join(dir, "cases.json"), JSON.stringify(candidates, null, 2), "utf8");
  const logs: string[] = [];
  const library = runCompiler(
    csc,
    [
      "/nologo",
      "/codepage:65001",
      "/optimize+",
      "/target:library",
      "/out:TracePiChecks.dll",
      "/reference:System.Web.Extensions.dll",
      "TracePiChecks.cs",
    ],
    dir,
  );
  logs.push(library.output);
  if (!library.ok)
    return { ok: false, error: "托管类库编译失败（TracePiChecks.dll）。", output: logs.join("\n").slice(0, 4000) };
  const runner = runCompiler(
    csc,
    [
      "/nologo",
      "/codepage:65001",
      "/optimize+",
      "/target:exe",
      "/out:TracePiTestRunner.exe",
      "/reference:TracePiChecks.dll",
      "TracePiTestRunner.cs",
    ],
    dir,
  );
  logs.push(runner.output);
  if (!runner.ok)
    return { ok: false, error: "独立测试程序编译失败（TracePiTestRunner.exe）。", output: logs.join("\n").slice(0, 4000) };
  try {
    const results = runRunner(dir);
    const dllPath = join(dir, "TracePiChecks.dll");
    const runnerPath = join(dir, "TracePiTestRunner.exe");
    return {
      ok: true,
      dll: "TracePiChecks.dll",
      runner: "TracePiTestRunner.exe",
      dllSha: sha256(dllPath),
      dllBytes: statSync(dllPath).size,
      runnerSha: sha256(runnerPath),
      runnerBytes: statSync(runnerPath).size,
      compiler: "csc.exe（.NET Framework " + "4.x）",
      output: logs.join("\n").trim().slice(0, 2000) || "无警告或错误。",
      results,
    };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : "独立测试程序运行失败。", output: logs.join("\n").slice(0, 4000) };
  }
}

// Execute the already built independent runner against its stored data files.
export function runRunner(dir: string): any[] {
  const exe = join(dir, "TracePiTestRunner.exe");
  for (const name of ["TracePiTestRunner.exe", "TracePiChecks.dll", "record.json", "cases.json"])
    if (!existsSync(join(dir, name))) throw Error("缺少独立测试程序文件：" + name);
  const r = spawnSync(exe, ["record.json", "cases.json", "result.json"], {
    cwd: dir,
    encoding: "utf8",
    windowsHide: true,
    timeout: 30000,
  });
  if (r.status !== 0)
    throw Error("独立测试程序运行失败：" + String(r.stderr || r.stdout || r.error || "未知错误").slice(0, 300));
  const parsed = JSON.parse(readFileSync(join(dir, "result.json"), "utf8"));
  if (!Array.isArray(parsed)) throw Error("独立测试程序没有返回有效结果。");
  return parsed;
}

// Both engines implement the same fixed rules; compare the verifiable fields.
export function sameEngineResults(js: TestResult[], dll: any[]): boolean {
  if (js.length !== dll.length) return false;
  return js.every((r, i) => {
    const d = dll[i];
    return (
      !!d &&
      d.id === r.id &&
      d.status === r.status &&
      d.expected === r.expected &&
      d.actual === r.actual &&
      d.limitations === r.limitations &&
      JSON.stringify(d.evidence) === JSON.stringify(r.evidence)
    );
  });
}

export function mergeDllResults(js: TestResult[], dll: any[]): TestResult[] {
  return js.map((r, i) => {
    const d = dll[i];
    if (!d) return r;
    const status = d.status as TestStatus;
    return {
      ...r,
      status,
      statusText: statusLabels[status] ?? r.statusText,
      expected: String(d.expected ?? r.expected),
      actual: String(d.actual ?? r.actual),
      limitations: String(d.limitations ?? r.limitations),
      evidence: Array.isArray(d.evidence) ? d.evidence.map(String) : r.evidence,
    };
  });
}

export function dllCandidates(candidates: DllCandidate[]): DllCandidate[] {
  return candidates.map((c) => ({
    id: c.id,
    title: c.title,
    kind: c.kind,
    evidence: c.evidence,
    ...(c.module ? { module: c.module } : {}),
  }));
}
