"""Local PE metadata and a fixed Frida observation on a fresh, user-selected EXE."""
import hashlib
import json
import os
from pathlib import Path
import sys
import threading
import time

sys.stdout.reconfigure(encoding="utf-8")


def pick():
    import tkinter as tk
    from tkinter import filedialog
    root = tk.Tk()
    root.withdraw()
    root.attributes("-topmost", True)
    try:
        return filedialog.askopenfilename(parent=root, title="选择本地 Windows 程序",
                                          filetypes=[("Windows 程序", "*.exe")])
    finally:
        root.destroy()


def read_target(filename):
    path = Path(filename)
    if not path.is_absolute() or len(path.drive) != 2 or ":" in str(path)[2:]:
        raise ValueError("请选择本机磁盘上的 EXE 文件。")
    path = path.resolve(strict=True)
    if len(path.drive) != 2 or not path.is_file() or path.suffix.lower() != ".exe":
        raise ValueError("第一版支持本地 Windows EXE 文件。")
    with path.open("rb") as f:
        size = os.fstat(f.fileno()).st_size
        sha = hashlib.file_digest(f, "sha256").hexdigest()
    return path, sha, size


def label(value):
    return (value or b"").split(b"\0")[0][:100].decode("ascii", "replace")


def execution_level(pe):
    """读取 RT_MANIFEST 的 requestedExecutionLevel：requireAdministrator / highestAvailable / asInvoker；无清单返回 None。"""
    import pefile
    import re
    try:
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
        root = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
        for kind in getattr(root, "entries", []):
            if kind.struct.Name & 0x80000000 or kind.struct.Id != 24:
                continue
            for name in kind.directory.entries:
                for lang in name.directory.entries:
                    manifest = pe.get_data(lang.data.struct.OffsetToData,
                                           min(lang.data.struct.Size, 65536))
                    if b"requestedExecutionLevel" not in manifest:
                        return "asInvoker"
                    match = re.search(rb"""requestedExecutionLevel[^>]*\blevel\s*=\s*["']([^"']+)["']""",
                                      manifest, re.IGNORECASE)
                    level = match.group(1).decode("ascii", "replace") if match else "asInvoker"
                    return level if level in ("asInvoker", "highestAvailable", "requireAdministrator") else "asInvoker"
            return None
    except Exception:
        return None
    return None


def inspect(path, sha, size):
    import pefile
    with pefile.PE(str(path), fast_load=True) as pe:
        h, opt = pe.FILE_HEADER, pe.OPTIONAL_HEADER
        if not 0 < h.NumberOfSections <= 96 or len(pe.sections) != h.NumberOfSections:
            raise ValueError("PE 区段表异常。")
        if (pe.is_dll() or not h.Characteristics & 2 or opt.Subsystem not in (2, 3)
                or h.Machine not in (0x14c, 0x8664, 0xaa64)):
            raise ValueError("仅支持 x86、x64 或 ARM64 的 Windows 桌面及控制台 EXE。")
        sections = []
        for s in pe.sections:
            flags = "".join(c if s.Characteristics & bit else "-" for c, bit in
                            zip("RWX", [0x40000000, 0x80000000, 0x20000000]))
            sections.append(dict(name=label(s.Name), rva=s.VirtualAddress,
                                 size=s.SizeOfRawData, virtual=s.Misc_VirtualSize,
                                 entropy=round(s.get_entropy(), 2), flags=flags))
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        imports = []
        entries = getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
        for dll in entries[:128]:
            names = [label(i.name) if i.name else "#" + str(i.ordinal) for i in dll.imports[:200]]
            imports.append(dict(name=label(dll.dll), count=len(dll.imports), symbols=names))
        return dict(name=path.name, path=str(path), sha=sha, bytes=size,
                    arch={0x14c: "x86", 0x8664: "x64", 0xaa64: "arm64"}[h.Machine],
                    format="PE32+" if opt.Magic == 0x20b else "PE32",
                    subsystem="Windows GUI" if opt.Subsystem == 2 else "Windows Console",
                    elevation=execution_level(pe),
                    entry=opt.AddressOfEntryPoint, image=opt.SizeOfImage,
                    sections=sections, imports=imports, importTotal=len(entries),
                    importCount=sum(len(d.imports) for d in entries),
                    pefile=pefile.__version__)


# Built-in snapshot script. AI-written probe scripts may be injected by the host on request.
SNAPSHOT = """
rpc.exports = {
    snapshot() {
        return { arch: Process.arch, main: Process.mainModule.name,
                 image: Process.mainModule.size, platform: Process.platform,
                 modules: Process.enumerateModules().map(m => m.name).slice(0, 512) };
    }
};
"""


def observe(path, sha, expected):
    if sha != expected:
        raise ValueError("样本已更改，请重新进行静态分析。")
    import frida
    # Do not pass model credentials from the host environment to a sample.
    keep = {"SYSTEMROOT", "WINDIR", "TEMP", "TMP", "USERPROFILE", "APPDATA",
            "LOCALAPPDATA", "PROGRAMDATA", "SYSTEMDRIVE", "COMSPEC"}
    env = {k: v for k, v in os.environ.items() if k.upper() in keep}
    env["PATH"] = str(Path(os.environ["SystemRoot"]) / "System32")
    import _winapi
    device = frida.get_local_device()
    start = time.monotonic()
    pid = device.spawn(str(path), argv=[str(path)], cwd=str(path.parent), envp=env, stdio="pipe")

    MAX_SCRIPTS = 4
    MAX_EVENTS = 400
    MAX_EVENT_CHARS = 4000
    scripts = {}
    events = []
    events_lock = threading.Lock()
    dropped_events = 0

    def push_event(script_id, kind, payload):
        nonlocal dropped_events
        if isinstance(payload, str):
            text = payload
        else:
            try:
                text = json.dumps(payload, ensure_ascii=False, default=str)
            except Exception:
                text = str(payload)
        text = text[:MAX_EVENT_CHARS]
        with events_lock:
            if len(events) >= MAX_EVENTS:
                events.pop(0)
                dropped_events += 1
            events.append(dict(script=script_id, type=kind,
                               at=round((time.monotonic() - start) * 1000), data=text))

    def message_handler(script_id):
        def on_message(message, data):
            kind = message.get("type") if isinstance(message, dict) else None
            if kind == "send":
                payload = message.get("payload")
                if data:
                    try:
                        import base64
                        raw = bytes(data)
                        info = dict(payload) if isinstance(payload, dict) else {"payload": payload}
                        if len(raw) <= 8192:
                            info["binary_base64"] = base64.b64encode(raw).decode("ascii")
                        else:
                            info["binary_bytes"] = len(raw)
                        payload = info
                    except Exception:
                        pass
                push_event(script_id, "send", payload)
            elif kind == "error":
                push_event(script_id, "error", dict(
                    description=str(message.get("description", "脚本错误"))[:1000],
                    stack=str(message.get("stack", ""))[:2000]))
        return on_message

    def drain_events():
        nonlocal dropped_events
        with events_lock:
            out = list(events)
            events.clear()
            dropped = dropped_events
            dropped_events = 0
        return out, dropped

    def run_script_command(command):
        cmd = command.get("cmd")
        sid = str(command.get("id", ""))[:16]
        if cmd == "inject":
            source = command.get("source")
            if not sid or not isinstance(source, str) or not source.strip():
                return dict(cmd="inject", id=sid, ok=False, error="脚本为空。")
            if sid in scripts and scripts[sid]["active"]:
                return dict(cmd="inject", id=sid, ok=False, error="脚本编号已存在。")
            if sum(1 for v in scripts.values() if v["active"]) >= MAX_SCRIPTS:
                return dict(cmd="inject", id=sid, ok=False, error="同时最多运行 4 个注入脚本。")
            if len(source) > 20000:
                return dict(cmd="inject", id=sid, ok=False, error="脚本超过 20000 个字符。")
            script = None
            try:
                script = session.create_script(source, name="tracepi-" + sid)
                script.on("message", message_handler(sid))
                script.load()
            except Exception as err:
                if script is not None:
                    try:
                        script.unload()
                    except Exception:
                        pass
                return dict(cmd="inject", id=sid, ok=False,
                            error=(type(err).__name__ + " · " + str(err))[:400])
            scripts[sid] = dict(script=script, active=True)
            return dict(cmd="inject", id=sid, ok=True)
        if cmd == "unload":
            entry = scripts.get(sid)
            if not entry or not entry["active"]:
                return dict(cmd="unload", id=sid, ok=False, error="脚本未在运行。")
            try:
                entry["script"].unload()
            except Exception as err:
                return dict(cmd="unload", id=sid, ok=False,
                            error=(type(err).__name__ + " · " + str(err))[:400])
            entry["active"] = False
            return dict(cmd="unload", id=sid, ok=True)
        return None

    # Hold a Windows handle so timeout cleanup can never target a recycled PID.
    process_terminate = 0x0001
    try:
        process = _winapi.OpenProcess(_winapi.SYNCHRONIZE | process_terminate, False, pid)
    except OSError:
        try:
            device.kill(pid)
        except frida.ProcessNotFoundError:
            pass
        raise

    def stop_child():
        if _winapi.WaitForSingleObject(process, 0) == _winapi.WAIT_TIMEOUT:
            try:
                _winapi.TerminateProcess(process, 0)
            except PermissionError:
                if _winapi.WaitForSingleObject(process, 1000) != _winapi.WAIT_OBJECT_0:
                    raise

    # Only guard startup. After resume there is no lifetime limit on the application.
    watchdog = threading.Timer(15, stop_child)
    watchdog.daemon = True
    resumed = False
    terminate = False
    try:
        watchdog.start()
        session = device.attach(pid)
        try:
            agent = session.create_script(SNAPSHOT)
            agent.load()
            first = agent.exports_sync.snapshot()
            if first["main"].casefold() != path.name.casefold():
                raise RuntimeError("主模块名称与静态样本不一致。")
            watchdog.cancel()
            watchdog.join()
            device.resume(pid)
            resumed = True
            last = None
            count = 1
            command = "sample"
            while True:
                alive = _winapi.WaitForSingleObject(process, 0) == _winapi.WAIT_TIMEOUT
                inject_result = None
                if isinstance(command, dict):
                    if alive and session is not None and not session.is_detached:
                        inject_result = run_script_command(command)
                    else:
                        inject_result = dict(cmd=command.get("cmd"), id=str(command.get("id", ""))[:16],
                                             ok=False, error="观测会话已结束。")
                status = "running" if alive else "exited"
                if alive:
                    try:
                        last = agent.exports_sync.snapshot()
                        count += 1
                    except frida.InvalidOperationError:
                        status = ("exited" if _winapi.WaitForSingleObject(process, 50)
                                  == _winapi.WAIT_OBJECT_0 else "disconnected")
                if command in ("stop", "stop-close") and alive:
                    terminate = command == "stop-close"
                    status = "terminated" if terminate else "detached"
                result = dict(sha=sha, pid=pid, frida=frida.__version__, mode="spawn",
                              interactive=True, status=status, samples=count,
                              first=first, last=last, elapsed=round((time.monotonic() - start) * 1000))
                pending, dropped = drain_events()
                if pending or dropped:
                    result["events"] = pending
                    if dropped:
                        result["eventsDropped"] = dropped
                if inject_result is not None:
                    result["inject"] = inject_result
                if status != "running":
                    for entry in scripts.values():
                        entry["active"] = False
                    return result
                print(json.dumps({"result": result}, ensure_ascii=False), flush=True)
                raw = sys.stdin.readline()
                if not raw:
                    return None
                command = parse_command(raw.strip())
                if command is None:
                    # Lost the workbench. Detach without closing a running application.
                    return None
        finally:
            if not session.is_detached:
                session.detach()
    finally:
        watchdog.cancel()
        try:
            if watchdog.ident is not None:
                watchdog.join()
            if not resumed or terminate:
                stop_child()
                if _winapi.WaitForSingleObject(process, 2000) != _winapi.WAIT_OBJECT_0:
                    raise RuntimeError("无法确认主进程已退出，请检查运行状态。")
        finally:
            _winapi.CloseHandle(process)


def parse_command(line):
    if line in ("sample", "stop", "stop-close"):
        return line
    if line.startswith("{"):
        try:
            obj = json.loads(line)
        except Exception:
            return None
        if isinstance(obj, dict) and obj.get("cmd") in ("inject", "unload"):
            return obj
    return None

def main():
    command = sys.argv[1]
    if command == "pick":
        return pick()
    path, sha, size = read_target(sys.argv[2])
    if command == "static":
        return inspect(path, sha, size)
    if command == "watch":
        return observe(path, sha, sys.argv[3])
    raise ValueError("无效操作")


if __name__ == "__main__":
    try:
        print(json.dumps({"result": main()}, ensure_ascii=False), flush=True)
    except Exception as err:
        print(json.dumps({"error": f"{type(err).__name__} · {str(err)[:300]}"}, ensure_ascii=False), flush=True)
