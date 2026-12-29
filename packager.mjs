// 把注入助手生成的 hooks.gen.cpp 与 native/ 运行时、MinHook 一起用 zig 编译为
// 带 WebSocket 服务的 MinHook DLL。构建只依赖项目 .venv 中的 ziglang（或 PATH 中的 zig）。
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const projectRoot = fileURLToPath(new URL("./", import.meta.url));
export const nativeDir = join(projectRoot, "native");
const minhookDir = join(nativeDir, "minhook");

export const PACKAGE_TARGETS = {
  x64: "x86_64-windows-gnu",
  x86: "x86-windows-gnu",
};

export const MAX_GENERATED_SOURCE = 300000;

const MINHOOK_UNITS = [
  ["buffer.c", "buffer.o"],
  ["hook.c", "hook.o"],
  ["trampoline.c", "trampoline.o"],
  ["hde/hde64.c", "hde64.o"],
  ["hde/hde32.c", "hde32.o"],
];

export function findZig() {
  const local = join(projectRoot, ".venv", "Lib", "site-packages", "ziglang", "zig.exe");
  if (existsSync(local)) return local;
  const probe = spawnSync("zig", ["version"], { encoding: "utf8", windowsHide: true });
  return probe.status === 0 ? "zig" : "";
}

export function validateGeneratedSource(source) {
  if (typeof source !== "string" || !source.trim()) return "生成的 C++ 源码为空。";
  if (source.length > MAX_GENERATED_SOURCE) return "生成的 C++ 源码超过 300000 个字符。";
  if (!/tracepi_runtime\.hpp/.test(source)) return "生成的源码必须包含 #include \"tracepi_runtime.hpp\"。";
  if (/\bDllMain\s*\(/.test(source)) return "生成的源码不能自定义 DllMain，运行时已提供。";
  return "";
}

function runZig(zig, args, timeout = 120000) {
  const result = spawnSync(zig, args, { cwd: projectRoot, encoding: "utf8", windowsHide: true, timeout });
  const output = [result.stdout || "", result.stderr || ""].filter(Boolean).join("\n").trim();
  if (result.error) return { ok: false, output: (output + "\n" + result.error.message).trim() };
  if (result.status !== 0) return { ok: false, output: output || "zig 退出码 " + result.status };
  return { ok: true, output };
}

export function compilePackage({ dir, arch, source, port = 17654, timeout = 120000 }) {
  const error = validateGeneratedSource(source);
  if (error) return { ok: false, stage: "validate", log: error, error };
  const wsPort = Number.isInteger(Number(port)) && Number(port) >= 1 && Number(port) <= 65535 ? Number(port) : 17654;
  const triple = PACKAGE_TARGETS[arch];
  if (!triple) {
    const message = "MinHook 打包仅支持 x64 与 x86 样本；当前样本架构为 " + (arch || "未知") + "（ARM64 不支持）。";
    return { ok: false, stage: "arch", log: message, error: message };
  }
  const zig = findZig();
  if (!zig) {
    const message = "未找到 zig 编译器：请确认 .venv 中已安装 ziglang（启动脚本会按 requirements.txt 安装），或 PATH 中有 zig。";
    return { ok: false, stage: "toolchain", log: message, error: message };
  }
  mkdirSync(dir, { recursive: true });
  const buildDir = join(dir, "build");
  mkdirSync(buildDir, { recursive: true });
  const sourceFile = join(dir, "hooks.gen.cpp");
  writeFileSync(sourceFile, source.endsWith("\n") ? source : source + "\n", "utf8");
  const dllPath = join(dir, "TracePiHooks.dll");
  const logs = [`目标架构 ${arch}（${triple}）`, `源码 ${sourceFile}`];
  const common = ["-target", triple, "-O2"];
  const objects = [];
  for (const [rel, obj] of MINHOOK_UNITS) {
    const src = join(minhookDir, "src", rel);
    const out = join(buildDir, obj);
    const step = runZig(
      zig,
      ["cc", ...common, "-I", join(minhookDir, "include"), "-I", join(minhookDir, "src"), "-c", src, "-o", out],
      timeout,
    );
    logs.push(`$ zig cc -c ${rel}\n${step.output}`.trim());
    if (!step.ok)
      return finishFailure(dir, logs, step.output, "编译 MinHook " + rel);
    objects.push(out);
  }
  const cxxFlags = [
    "c++",
    ...common,
    "-std=c++17",
    "-DWIN32_LEAN_AND_MEAN",
    "-DNOMINMAX",
    "-I",
    nativeDir,
    "-I",
    join(minhookDir, "include"),
  ];
  const runtimeObj = join(buildDir, "tracepi_runtime.o");
  const runtimeStep = runZig(
    zig,
    [
      ...cxxFlags,
      "-DTRACEPI_DEFAULT_PORT=" + wsPort,
      "-c",
      join(nativeDir, "tracepi_runtime.cpp"),
      "-o",
      runtimeObj,
    ],
    timeout,
  );
  logs.push(`$ zig c++ -c tracepi_runtime.cpp\n${runtimeStep.output}`.trim());
  if (!runtimeStep.ok)
    return finishFailure(dir, logs, runtimeStep.output, "编译 TracePi 运行时");
  objects.push(runtimeObj);
  const genObj = join(buildDir, "hooks.gen.o");
  const genStep = runZig(zig, [...cxxFlags, "-c", sourceFile, "-o", genObj], timeout);
  logs.push(`$ zig c++ -c hooks.gen.cpp\n${genStep.output}`.trim());
  if (!genStep.ok)
    return finishFailure(dir, logs, genStep.output, "编译生成的 hooks.gen.cpp");
  objects.push(genObj);
  const linkStep = runZig(
    zig,
    [
      "c++",
      "-target",
      triple,
      "-shared",
      "-o",
      dllPath,
      ...objects,
      "-lws2_32",
      "-luser32",
      "-ladvapi32",
      "-lshell32",
      "-lole32",
      "-lpsapi",
      "-static-libgcc",
      "-static-libstdc++",
    ],
    timeout,
  );
  logs.push(`$ zig c++ -shared -o TracePiHooks.dll\n${linkStep.output}`.trim());
  if (!linkStep.ok)
    return finishFailure(dir, logs, linkStep.output, "链接 DLL");
  if (!existsSync(dllPath)) return finishFailure(dir, logs, "未生成 TracePiHooks.dll", "链接 DLL");
  const dll = readFileSync(dllPath);
  const log = logs.join("\n\n") + "\n";
  writeFileSync(join(dir, "build.log"), log, "utf8");
  return {
    ok: true,
    log,
    dllPath,
    dllFile: "TracePiHooks.dll",
    dllBytes: dll.length,
    dllSha: createHash("sha256").update(dll).digest("hex"),
    sourceFile,
    stage: "done",
  };
}

function finishFailure(dir, logs, detail, stage) {
  const message = (detail || "编译失败").trim().slice(0, 4000);
  const log = logs.join("\n\n") + "\n\n失败：" + message + "\n";
  try {
    writeFileSync(join(dir, "build.log"), log, "utf8");
  } catch {}
  return { ok: false, stage, log, error: message.split("\n").slice(0, 12).join("\n").slice(0, 1500) };
}

// 命令行：node packager.mjs build <package-dir> <x64|x86>
// 供注入助手通过 shell 在修改 hooks.gen.cpp 后重新编译。
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [command, dir, arch, portArg] = process.argv.slice(2);
  if (command !== "build" || !dir || !arch) {
    console.log("用法：node packager.mjs build <package-dir> <x64|x86> [ws-port]");
    process.exit(2);
  }
  const sourceFile = join(dir, "hooks.gen.cpp");
  if (!existsSync(sourceFile)) {
    console.log(JSON.stringify({ ok: false, error: "找不到 " + sourceFile + "，请先生成 hooks.gen.cpp。" }));
    process.exit(1);
  }
  let port = Number(portArg);
  if (!portArg) {
    try {
      port = Number(JSON.parse(readFileSync(join(dir, "package.json"), "utf8")).port);
    } catch {}
  }
  const result = compilePackage({ dir, arch, source: readFileSync(sourceFile, "utf8"), port });
  console.log(
    JSON.stringify({
      ok: result.ok,
      stage: result.stage,
      dllBytes: result.dllBytes,
      dllSha: result.dllSha,
      error: result.error,
    }),
  );
  process.exit(result.ok ? 0 : 1);
}
