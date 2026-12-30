// 编译并定位 TracePi 注入器（把 TracePiHooks.dll 注入目标进程的本地工具）。
// 仅依赖项目 .venv 中的 ziglang（或 PATH 中的 zig），构建产物缓存在 .local/bin。
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { PACKAGE_TARGETS, findZig, nativeDir, projectRoot } from "./packager.mjs";

const sourceFile = join(nativeDir, "tracepi_injector.cpp");
const outDir = join(projectRoot, ".local", "bin");

export function injectorExePath(arch) {
  return join(outDir, "TracePiInjector-" + arch + ".exe");
}

export function compileInjector(arch, timeout = 60000) {
  const triple = PACKAGE_TARGETS[arch];
  if (!triple) {
    return { ok: false, error: "注入器仅支持 x64 与 x86 样本；当前样本架构为 " + (arch || "未知") + "。" };
  }
  const exePath = injectorExePath(arch);
  try {
    if (existsSync(exePath) && statSync(exePath).mtimeMs >= statSync(sourceFile).mtimeMs) {
      return { ok: true, exePath };
    }
  } catch {}
  const zig = findZig();
  if (!zig) return { ok: false, error: "未找到 zig 编译器：请确认 .venv 中已安装 ziglang，或 PATH 中有 zig。" };
  mkdirSync(outDir, { recursive: true });
  const result = spawnSync(
    zig,
    [
      "c++",
      "-target",
      triple,
      "-O2",
      "-std=c++17",
      "-DWIN32_LEAN_AND_MEAN",
      "-DNOMINMAX",
      sourceFile,
      "-o",
      exePath,
      "-lshell32",
      "-static-libgcc",
      "-static-libstdc++",
    ],
    { cwd: projectRoot, encoding: "utf8", windowsHide: true, timeout },
  );
  const output = [result.stdout || "", result.stderr || ""].filter(Boolean).join("\n").trim();
  if (result.error || result.status !== 0 || !existsSync(exePath)) {
    return {
      ok: false,
      error: "编译注入器失败：" + (output || result.error?.message || "zig 退出码 " + result.status).slice(0, 1500),
    };
  }
  return { ok: true, exePath };
}
