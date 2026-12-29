"""Local PE metadata and a fixed Frida observation on a fresh, user-selected EXE."""
import hashlib
import json
import os
from pathlib import Path
import sys
import threading
import time

sys.stdout.reconfigure(encoding="utf-8")


RESOURCE_TYPES = {1: "CURSOR", 2: "BITMAP", 3: "ICON", 4: "MENU", 5: "DIALOG", 6: "STRING", 7: "FONTDIR",
                  8: "FONT", 9: "ACCELERATOR", 10: "RCDATA", 11: "MESSAGETABLE", 12: "GROUP_CURSOR",
                  14: "GROUP_ICON", 16: "VERSION", 17: "DLGINCLUDE", 19: "PLUGPLAY", 20: "VXD",
                  21: "ANICURSOR", 22: "ANIICON", 23: "HTML", 24: "MANIFEST"}
ARCHES = {0x14c: "x86", 0x8664: "x64", 0xaa64: "arm64"}
PE_SUFFIXES = (".exe", ".dll", ".ocx", ".cpl", ".scr", ".sys")
MAX_RESOURCES = 300
MAX_FILES = 200


def pick():
    import tkinter as tk
    from tkinter import filedialog
    root = tk.Tk()
    root.withdraw()
    root.attributes("-topmost", True)
    try:
        return filedialog.askopenfilename(parent=root, title="选择本地 Windows 程序",
                                          filetypes=[("Windows 程序", "*.exe;*.dll")])
    finally:
        root.destroy()


def read_target(filename):
    path = Path(filename)
    if not path.is_absolute() or len(path.drive) != 2 or ":" in str(path)[2:]:
        raise ValueError("请选择本机磁盘上的 EXE 或 DLL 文件。")
    path = path.resolve(strict=True)
    if len(path.drive) != 2 or not path.is_file() or path.suffix.lower() not in (".exe", ".dll"):
        raise ValueError("仅支持本地 Windows EXE 或 DLL 文件。")
    with path.open("rb") as f:
        size = os.fstat(f.fileno()).st_size
        sha = hashlib.file_digest(f, "sha256").hexdigest()
    return path, sha, size


def label(value):
    return (value or b"").split(b"\0")[0][:100].decode("ascii", "replace")


def manifest_level(manifest):
    import re
    if manifest is None:
        return None
    if b"requestedExecutionLevel" not in manifest:
        return "asInvoker"
    match = re.search(rb"""requestedExecutionLevel[^>]*\blevel\s*=\s*["']([^"']+)["']""",
                      manifest, re.IGNORECASE)
    level = match.group(1).decode("ascii", "replace") if match else "asInvoker"
    return level if level in ("asInvoker", "highestAvailable", "requireAdministrator") else "asInvoker"


def resource_label(entry, is_type):
    struct = getattr(entry, "struct", None)
    if struct is not None and getattr(struct, "Name", 0) & 0x80000000:
        try:
            return str(entry.name)
        except Exception:
            return "#" + str(getattr(struct, "Name", 0) & 0x7FFFFFFF)
    ident = getattr(struct, "Id", None) if struct is not None else getattr(entry, "id", None)
    if is_type:
        return RESOURCE_TYPES.get(ident, "#" + str(ident))
    return str(ident)


def pe_hint(pe, rva, size):
    """资源数据以 MZ/PE 头开头时返回内嵌 PE 的架构和格式。"""
    if size < 64:
        return None
    try:
        head = pe.get_data(rva, 64)
        if len(head) < 64 or head[:2] != b"MZ":
            return None
        offset = int.from_bytes(head[0x3C:0x40], "little")
        if offset < 64 or offset + 26 > size:
            return None
        sig = pe.get_data(rva + offset, 26)
        if len(sig) < 26 or sig[:4] != b"PE\0\0":
            return None
        machine = int.from_bytes(sig[4:6], "little")
        magic = int.from_bytes(sig[24:26], "little")
        return dict(arch=ARCHES.get(machine, hex(machine)), format="PE32+" if magic == 0x20b else "PE32")
    except Exception:
        return None


def scan_resources(pe):
    """列出资源目录（类型/名称/语言/大小/是否内嵌 PE），并取出 RT_MANIFEST 内容。"""
    resources, manifest, total = [], None, 0
    root = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
    for kind in getattr(root, "entries", []):
        type_label = resource_label(kind, True)
        for name in getattr(getattr(kind, "directory", None), "entries", []):
            name_label = resource_label(name, False)
            for lang in getattr(getattr(name, "directory", None), "entries", []):
                data = getattr(lang, "data", None)
                if data is None:
                    continue
                total += 1
                if len(resources) >= MAX_RESOURCES:
                    continue
                entry = dict(type=type_label, name=name_label,
                             lang=getattr(getattr(lang, "struct", None), "Id", 0) or 0, size=data.struct.Size)
                hint = pe_hint(pe, data.struct.OffsetToData, data.struct.Size)
                if hint:
                    entry["pe"] = hint
                if type_label == "MANIFEST" and manifest is None:
                    try:
                        manifest = pe.get_data(data.struct.OffsetToData, min(data.struct.Size, 65536))
                    except Exception:
                        pass
                resources.append(entry)
    return resources, total, manifest


def execution_level(pe):
    """读取 RT_MANIFEST 的 requestedExecutionLevel：requireAdministrator / highestAvailable / asInvoker；无清单返回 None。"""
    import pefile
    try:
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
        _resources, _total, manifest = scan_resources(pe)
        return manifest_level(manifest)
    except Exception:
        return None


def export_info(pe):
    exports, total = [], 0
    try:
        symbols = getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", []) or []
        total = len(symbols)
        for sym in symbols[:200]:
            entry = dict(name=label(sym.name) if sym.name else "#" + str(sym.ordinal), ordinal=sym.ordinal)
            forwarder = label(sym.forwarder) if getattr(sym, "forwarder", None) else ""
            if forwarder:
                entry["forwarder"] = forwarder
            exports.append(entry)
    except Exception:
        pass
    return exports, total


def scan_siblings(path):
    """列出样本同目录的文件；PE 文件附带架构、类型和导出数量，供与导入表/运行时模块对照。"""
    files, total = [], 0
    try:
        items = sorted(path.parent.iterdir(), key=lambda item: item.name.lower())
    except OSError:
        return files, total
    for item in items:
        try:
            if item.name.lower() == path.name.lower() or not item.is_file():
                continue
            size = item.stat().st_size
        except OSError:
            continue
        total += 1
        if len(files) >= MAX_FILES:
            continue
        info = dict(name=item.name, kind="file", size=size)
        if item.suffix.lower() in PE_SUFFIXES:
            try:
                import pefile
                with pefile.PE(str(item), fast_load=True) as other:
                    info["arch"] = ARCHES.get(other.FILE_HEADER.Machine)
                    info["format"] = "PE32+" if other.OPTIONAL_HEADER.Magic == 0x20b else "PE32"
                    info["kind"] = "dll" if other.is_dll() else "exe"
                    try:
                        other.parse_data_directories(
                            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
                        exports = getattr(other, "DIRECTORY_ENTRY_EXPORT", None)
                        info["exports"] = len(exports.symbols) if exports is not None else 0
                    except Exception:
                        pass
            except Exception:
                pass
        files.append(info)
    return files, total


def inspect(path, sha, size):
    import pefile
    with pefile.PE(str(path), fast_load=True) as pe:
        h, opt = pe.FILE_HEADER, pe.OPTIONAL_HEADER
        if not 0 < h.NumberOfSections <= 96 or len(pe.sections) != h.NumberOfSections:
            raise ValueError("PE 区段表异常。")
        is_dll = bool(h.Characteristics & 0x2000)
        if ((not is_dll and not h.Characteristics & 2) or opt.Subsystem not in (2, 3)
                or h.Machine not in ARCHES):
            raise ValueError("仅支持 x86、x64 或 ARM64 的 Windows 桌面及控制台 EXE 或 DLL。")
        sections = []
        for s in pe.sections:
            flags = "".join(c if s.Characteristics & bit else "-" for c, bit in
                            zip("RWX", [0x40000000, 0x80000000, 0x20000000]))
            sections.append(dict(name=label(s.Name), rva=s.VirtualAddress,
                                 size=s.SizeOfRawData, virtual=s.Misc_VirtualSize,
                                 entropy=round(s.get_entropy(), 2), flags=flags))
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
        ])
        imports = []
        entries = getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
        for dll in entries[:128]:
            names = [label(i.name) if i.name else "#" + str(i.ordinal) for i in dll.imports[:200]]
            imports.append(dict(name=label(dll.dll), count=len(dll.imports), symbols=names))
        exports, export_total = export_info(pe)
        try:
            resources, resource_total, manifest = scan_resources(pe)
        except Exception:
            resources, resource_total, manifest = [], 0, None
        overlay_start = pe.get_overlay_data_start_offset()
        overlay = max(0, size - overlay_start) if overlay_start else 0
        files, file_total = scan_siblings(path)
        return dict(name=path.name, path=str(path), sha=sha, bytes=size,
                    kind="dll" if is_dll else "exe",
                    arch=ARCHES[h.Machine],
                    format="PE32+" if opt.Magic == 0x20b else "PE32",
                    subsystem="Windows GUI" if opt.Subsystem == 2 else "Windows Console",
                    elevation=manifest_level(manifest),
                    entry=opt.AddressOfEntryPoint, image=opt.SizeOfImage,
                    sections=sections, imports=imports, importTotal=len(entries),
                    importCount=sum(len(d.imports) for d in entries),
                    exports=exports, exportTotal=export_total,
                    resources=resources, resourceTotal=resource_total,
                    overlay=overlay, files=files, fileTotal=file_total,
                    pefile=pefile.__version__)


# Built-in snapshot script. AI-written probe scripts may be injected by the host on request.
SNAPSHOT = """
rpc.exports = {
    snapshot() {
        const mods = Process.enumerateModules();
        const main = Process.mainModule || mods[0];
        return { arch: Process.arch, main: main.name, image: main.size, platform: Process.platform,
                 modules: mods.map(m => m.name).slice(0, 512),
                 paths: mods.map(m => m.path || "").slice(0, 512) };
    }
};
"""

GONE = "目标进程已退出，无法继续观测。"


def observe(path, sha, expected, attach_pid=None, base_count=1):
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
    if attach_pid is None:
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
    if attach_pid is not None:
        # 重新连接到仍在运行的目标进程：只附着，不启动、不结束（除非用户选择 stop-close）。
        pid = attach_pid
        try:
            process = _winapi.OpenProcess(_winapi.SYNCHRONIZE | process_terminate, False, pid)
        except OSError:
            raise RuntimeError(GONE)
        if _winapi.WaitForSingleObject(process, 0) != _winapi.WAIT_TIMEOUT:
            _winapi.CloseHandle(process)
            raise RuntimeError(GONE)
    else:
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
    resumed = attach_pid is not None
    terminate = False
    try:
        if attach_pid is None:
            watchdog.start()
        try:
            session = device.attach(pid)
        except frida.ProcessNotFoundError:
            raise RuntimeError(GONE)
        try:
            agent = session.create_script(SNAPSHOT)
            agent.load()
            try:
                first = agent.exports_sync.snapshot()
            except frida.InvalidOperationError:
                raise RuntimeError(GONE)
            if first["main"].casefold() != path.name.casefold():
                raise RuntimeError("主模块名称与静态样本不一致。")
            if attach_pid is None:
                watchdog.cancel()
                watchdog.join()
                device.resume(pid)
                resumed = True
            last = None
            count = base_count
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
                    except Exception:
                        # 单次快照失败不结束观测，保留上一次有效快照，下个采样周期重试。
                        pass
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
    if command == "attach":
        return observe(path, sha, sys.argv[3], attach_pid=int(sys.argv[4]), base_count=int(sys.argv[5]))
    raise ValueError("无效操作")


if __name__ == "__main__":
    try:
        print(json.dumps({"result": main()}, ensure_ascii=False), flush=True)
    except Exception as err:
        print(json.dumps({"error": f"{type(err).__name__} · {str(err)[:300]}"}, ensure_ascii=False), flush=True)
