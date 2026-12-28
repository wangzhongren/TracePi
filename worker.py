"""Local PE metadata and a fixed Frida observation on a fresh, user-selected EXE."""
import hashlib
import json
import os
from pathlib import Path
import sys
import threading
import time

sys.stdout.reconfigure(encoding="utf-8")
LIMIT = 128 * 1024 * 1024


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
        data = f.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError("样本超过 128 MiB。")
    return path, data, hashlib.sha256(data).hexdigest()


def label(value):
    return (value or b"").split(b"\0")[0][:100].decode("ascii", "replace")


def inspect(path, data, sha):
    import pefile
    with pefile.PE(data=data, fast_load=True) as pe:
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
        return dict(name=path.name, path=str(path), sha=sha, bytes=len(data),
                    arch={0x14c: "x86", 0x8664: "x64", 0xaa64: "arm64"}[h.Machine],
                    format="PE32+" if opt.Magic == 0x20b else "PE32",
                    subsystem="Windows GUI" if opt.Subsystem == 2 else "Windows Console",
                    entry=opt.AddressOfEntryPoint, image=opt.SizeOfImage,
                    sections=sections, imports=imports, importTotal=len(entries),
                    importCount=sum(len(d.imports) for d in entries),
                    pefile=pefile.__version__)


# No user-provided scripts, process identifiers, memory reads or API interception.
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
                if status != "running":
                    return result
                print(json.dumps({"result": result}, ensure_ascii=False), flush=True)
                command = sys.stdin.readline().strip()
                if command not in ("sample", "stop", "stop-close"):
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


def main():
    command = sys.argv[1]
    if command == "pick":
        return pick()
    path, data, sha = read_target(sys.argv[2])
    if command == "static":
        return inspect(path, data, sha)
    if command == "watch":
        return observe(path, sha, sys.argv[3])
    raise ValueError("无效操作")


if __name__ == "__main__":
    try:
        print(json.dumps({"result": main()}, ensure_ascii=False), flush=True)
    except Exception as err:
        print(json.dumps({"error": f"{type(err).__name__} · {str(err)[:300]}"}, ensure_ascii=False), flush=True)
