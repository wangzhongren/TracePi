import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import { spawn } from "node:child_process";
import { root, worker } from "../.pi/extensions/reverse.ts";

mkdirSync(join(root, ".local"), { recursive: true });
const temp = mkdtempSync(join(root, ".local", "shot-"));
const python = join(root, ".venv", "Scripts", "python.exe");
const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));

function startWindow(t, title) {
  return new Promise((resolve, reject) => {
    const code = [
      "import tkinter as tk, os",
      "r = tk.Tk()",
      `r.title(${JSON.stringify(title)})`,
      "r.geometry('360x220+140+140')",
      "c = tk.Canvas(r, bg='#ff5522')",
      "c.pack(fill='both', expand=True)",
      "c.create_rectangle(20, 20, 200, 120, fill='#3366ff')",
      "r.update()",
      "print('ready', os.getpid(), flush=True)",
      "r.after(20000, r.destroy)",
      "r.mainloop()",
    ].join("\n");
    const child = spawn(python, ["-c", code], { cwd: root, stdio: ["ignore", "pipe", "pipe"] });
    let out = "",
      err = "",
      settled = false;
    const timer = setTimeout(() => finish(Error("Tk 窗口进程启动超时：" + out + " " + err)), 15000);
    const finish = (failure, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      child.stdout.off("data", onData);
      child.stderr.off("data", onErr);
      child.off("exit", onExit);
      if (failure) {
        try {
          child.kill();
        } catch {}
        return reject(failure);
      }
      t.after(() => {
        try {
          process.kill(value.pid);
        } catch {}
        try {
          child.kill();
        } catch {}
      });
      resolve(value);
    };
    const onData = (chunk) => {
      out += chunk.toString("utf8");
      const match = /^ready (\d+)/m.exec(out);
      if (match) finish(null, { child, pid: Number(match[1]) });
    };
    const onErr = (chunk) => {
      err += chunk.toString("utf8");
    };
    const onExit = (code) => finish(Error("Tk 窗口进程提前退出 " + code + "：" + err.slice(0, 300)));
    child.stdout.on("data", onData);
    child.stderr.on("data", onErr);
    child.on("exit", onExit);
  });
}

test("worker.py shot lists and captures a live process window as PNG", { timeout: 60000 }, async (t) => {
  const title = "TracePiShot-" + randomUUID().slice(0, 8);
  const win = await startWindow(t, title);
  await sleep(200);
  const caseId = randomUUID();
  const caseDir = join(root, "cases", caseId);
  mkdirSync(caseDir, { recursive: true });
  t.after(() => rmSync(caseDir, { recursive: true, force: true }));

  const listed = await worker("shot", JSON.stringify({ pid: win.pid, list: true }));
  assert.equal(listed.pid, win.pid);
  assert.ok(Array.isArray(listed.windows));
  const main = listed.windows.find((w) => w.title === title);
  assert.ok(main, "窗口列表应包含 Tk 窗口：" + JSON.stringify(listed.windows));
  assert.match(main.hwnd, /^0x[0-9A-F]+$/);
  assert.equal(main.class, "TkTopLevel");
  assert.equal(main.minimized, false);
  assert.ok(main.rect.width >= 300 && main.rect.height >= 200);
  assert.equal(listed.screenshots.length, 0);
  assert.match(listed.note, /UI 观察/);

  const shot = await worker("shot", JSON.stringify({ pid: win.pid, title, case: caseId }));
  assert.equal(shot.screenshots.length, 1);
  const image = shot.screenshots[0];
  assert.equal(image.title, title);
  assert.equal(image.hwnd, main.hwnd);
  assert.ok(image.width >= 300 && image.height >= 200);
  assert.ok(["PrintWindow", "BitBlt"].includes(image.method));
  assert.ok(image.bytes > 500);
  assert.ok(image.file.startsWith(`cases/${caseId}/screenshots/`));
  assert.ok(image.file.endsWith(".png"));
  const file = join(root, image.file);
  assert.ok(existsSync(file));
  const png = readFileSync(file);
  assert.equal(png.subarray(0, 8).toString("hex"), "89504e470d0a1a0a");
  assert.equal(png.readUInt32BE(16), image.width);
  assert.equal(png.readUInt32BE(20), image.height);
  assert.equal(png.length, image.bytes);

  // 按 hwnd 指定窗口与自定义 out 路径。
  const outPath = join(temp, "custom-shot.png");
  const byHwnd = await worker("shot", JSON.stringify({ pid: win.pid, hwnd: main.hwnd, out: outPath }));
  assert.equal(byHwnd.screenshots.length, 1);
  assert.ok(byHwnd.screenshots[0].file.endsWith("custom-shot.png"));
  assert.equal(byHwnd.screenshots[0].title, title);
  assert.ok(existsSync(outPath));
  assert.equal(readFileSync(outPath).subarray(0, 8).toString("hex"), "89504e470d0a1a0a");

  await assert.rejects(
    worker("shot", JSON.stringify({ pid: win.pid, title: "NoSuchWindow-" + title, case: caseId })),
    /没有标题包含/,
  );
  await assert.rejects(worker("shot", JSON.stringify({ pid: win.pid, title })), /需要提供 case/);
  await assert.rejects(
    worker("shot", JSON.stringify({ pid: win.pid, title, case: randomUUID() })),
    /找不到任务目录/,
  );
  await assert.rejects(worker("shot", JSON.stringify({ pid: 0, list: true })), /有效的 pid/);
  await assert.rejects(worker("shot", JSON.stringify({ pid: 999999999, case: caseId })), /没有可见的顶层窗口/);
});
