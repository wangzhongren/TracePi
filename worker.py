"""Local PE metadata and a fixed Frida observation on a fresh, user-selected EXE."""
import hashlib
import json
import os
from pathlib import Path
import queue
import re
import sys
import threading
import time

sys.stdout.reconfigure(encoding="utf-8")
# 主机通过管道发送 UTF-8 JSON（脚本源码可能含中文）；Windows 默认按本地代码页（如 GBK）解码会导致乱码或失败。
try:
    sys.stdin.reconfigure(encoding="utf-8")
except Exception:
    pass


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


def read_meta(path):
    with path.open("rb") as f:
        size = os.fstat(f.fileno()).st_size
        sha = hashlib.file_digest(f, "sha256").hexdigest()
    return sha, size


def resolve_companion(path, name):
    if name is None or (isinstance(name, str) and not name.strip()):
        return path
    if not isinstance(name, str):
        raise ValueError("file 参数必须是样本同目录下的文件名。")
    name = name.strip()
    if Path(name).name != name or "/" in name or "\\" in name or name in (".", ".."):
        raise ValueError("file 只能是样本同目录下的文件名，不能包含路径。")
    base = path.parent.resolve()
    try:
        other = (base / name).resolve(strict=True)
    except OSError:
        raise ValueError("样本同目录下不存在文件：" + name)
    if other.parent != base or not other.is_file() or other.suffix.lower() not in (".exe", ".dll"):
        raise ValueError("只能分析样本同目录下的 EXE 或 DLL 文件。")
    return other


def open_pe(path):
    import pefile
    pe = pefile.PE(str(path), fast_load=True)
    names = ["IMAGE_DIRECTORY_ENTRY_IMPORT", "IMAGE_DIRECTORY_ENTRY_EXPORT",
             "IMAGE_DIRECTORY_ENTRY_RESOURCE", "IMAGE_DIRECTORY_ENTRY_EXCEPTION",
             "IMAGE_DIRECTORY_ENTRY_DEBUG", "IMAGE_DIRECTORY_ENTRY_TLS"]
    try:
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY[n] for n in names
                                               if n in pefile.DIRECTORY_ENTRY])
    except Exception:
        pass
    return pe


def import_slots(pe):
    base = int(pe.OPTIONAL_HEADER.ImageBase)
    slots, libs = {}, []
    for dll in getattr(pe, "DIRECTORY_ENTRY_IMPORT", None) or []:
        dll_name = label(dll.dll)
        entries = []
        for imp in getattr(dll, "imports", None) or []:
            name = label(imp.name) if imp.name else "#" + str(imp.ordinal)
            va = int(imp.address)
            entries.append(dict(name=name, iat_rva=va - base, iat_va=va))
            slots[va] = dll_name + "!" + name
        libs.append(dict(name=dll_name, symbols=entries))
    return slots, libs


def export_list(pe):
    base = int(pe.OPTIONAL_HEADER.ImageBase)
    out = []
    exp = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    for sym in getattr(exp, "symbols", None) or []:
        name = label(sym.name) if sym.name else "#" + str(sym.ordinal)
        forwarder = label(sym.forwarder) if getattr(sym, "forwarder", None) else ""
        item = dict(name=name, ordinal=int(sym.ordinal))
        if forwarder:
            item["forwarder"] = forwarder
        else:
            item["rva"] = int(sym.address)
            item["va"] = base + int(sym.address)
        out.append(item)
    return out


def parse_int_value(value, text="数值"):
    if isinstance(value, bool):
        raise ValueError(text + "格式无效。")
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str):
        raw = value.strip().lower()
        if raw.startswith("sub_"):
            raw = raw[4:]
        try:
            if raw.startswith("0x") or any(c in "abcdef" for c in raw):
                return int(raw, 16)
            return int(raw, 10)
        except ValueError:
            pass
    raise ValueError(text + "格式无效，请使用数字 RVA 或 0x 开头的十六进制地址。")


def section_for_rva(pe, rva):
    for s in pe.sections:
        start = int(s.VirtualAddress)
        span = max(int(s.Misc_VirtualSize), int(s.SizeOfRawData))
        if start <= rva < start + span:
            return s
    return None


def section_bytes_from_rva(pe, rva, length):
    s = section_for_rva(pe, rva)
    if s is None:
        return b""
    raw = s.get_data() or b""
    off = rva - int(s.VirtualAddress)
    if off < 0 or off >= len(raw):
        return b""
    return raw[off: off + max(0, length)]


def is_executable_rva(pe, rva):
    s = section_for_rva(pe, rva)
    return s is not None and bool(s.Characteristics & 0x20000000)


def make_disassembler(pe):
    from capstone import (Cs, CS_ARCH_X86, CS_ARCH_ARM64, CS_MODE_64, CS_MODE_32,
                          CS_MODE_ARM, CS_OPT_SYNTAX_INTEL)
    machine = pe.FILE_HEADER.Machine
    if machine == 0x8664:
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        md.syntax = CS_OPT_SYNTAX_INTEL
    elif machine == 0x14c:
        md = Cs(CS_ARCH_X86, CS_MODE_32)
        md.syntax = CS_OPT_SYNTAX_INTEL
    elif machine == 0xaa64:
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    else:
        raise ValueError("当前架构不支持反汇编。")
    md.detail = True
    return md


def instruction_refs(insn, bits):
    """返回 (立即数目标, 内存操作数有效地址) 的 VA 列表，仅 x86/x64。"""
    imms, mems = [], []
    if bits not in (32, 64):
        return imms, mems
    try:
        from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
    except Exception:
        return imms, mems
    mask = (1 << 64) - 1 if bits == 64 else (1 << 32) - 1
    for op in getattr(insn, "operands", None) or []:
        if op.type == X86_OP_IMM:
            imms.append(op.imm & mask)
        elif op.type == X86_OP_MEM:
            try:
                if op.mem.base == X86_REG_RIP:
                    mems.append((insn.address + insn.size + op.mem.disp) & mask)
                elif op.mem.base == 0 and op.mem.index == 0:
                    mems.append(op.mem.disp & mask)
            except Exception:
                pass
    return imms, mems


def named_addresses(pe, funcs, exports):
    base = int(pe.OPTIONAL_HEADER.ImageBase)
    named = {}
    for f in funcs:
        named[base + f["rva"]] = f.get("name") or ("sub_" + format(f["rva"], "x"))
    for e in exports:
        if e.get("va") is not None:
            named[e["va"]] = e["name"]
    return named


def annotate_instruction(insn, bits, iat_map, named):
    notes = []
    imms, mems = instruction_refs(insn, bits)
    for va in mems:
        if va in iat_map:
            notes.append("导入 " + iat_map[va])
        elif va in named:
            notes.append(named[va])
    for va in imms:
        if va in named and insn.mnemonic in ("call", "jmp", "jmpq"):
            notes.append("跳转到 " + named[va])
    out = []
    for note in notes:
        if note not in out:
            out.append(note)
    return "; ".join(out)


def function_table(pe):
    base = int(pe.OPTIONAL_HEADER.ImageBase)
    exports = export_list(pe)
    names, export_rvas = {}, []
    for e in exports:
        if e.get("rva") is not None:
            names.setdefault(e["rva"], e["name"])
            export_rvas.append(e["rva"])
    funcs = {}
    for entry in getattr(pe, "DIRECTORY_ENTRY_EXCEPTION", None) or []:
        struct = getattr(entry, "struct", None)
        begin = int(getattr(struct, "BeginAddress", 0) or 0)
        end = int(getattr(struct, "EndAddress", 0) or 0)
        if begin <= 0 or end <= begin:
            continue
        cur = funcs.get(begin)
        if cur is None or (cur.get("end") or 0) < end:
            funcs[begin] = dict(rva=begin, end=end)
    source = "exception-directory" if funcs else ""
    if not funcs:
        # 非 x64 / 无异常表：线性扫描可执行区段的直接 call 目标，再合并导出与入口。
        if pe.FILE_HEADER.Machine in (0x8664, 0x14c):
            try:
                md = make_disassembler(pe)
                md.skipdata = True
                from capstone.x86 import X86_OP_IMM
                scanned = 0
                for s in pe.sections:
                    if not (s.Characteristics & 0x20000000):
                        continue
                    data = s.get_data()
                    for insn in md.disasm(data, base + int(s.VirtualAddress)):
                        scanned += 1
                        if scanned > 400000:
                            break
                        if (insn.mnemonic == "call" and insn.operands
                                and insn.operands[0].type == X86_OP_IMM):
                            target = insn.operands[0].imm - base
                            if is_executable_rva(pe, target) and target not in funcs:
                                funcs[target] = dict(rva=target, end=None)
                    if scanned > 400000:
                        break
            except Exception:
                pass
        source = "exports+entry+call-scan"
    entry = int(pe.OPTIONAL_HEADER.AddressOfEntryPoint or 0)
    for rva in export_rvas + [entry]:
        if rva > 0 and rva not in funcs:
            funcs[rva] = dict(rva=rva, end=None)
    ordered = [funcs[k] for k in sorted(funcs)]
    for i, f in enumerate(ordered):
        if f.get("end"):
            continue
        if i + 1 < len(ordered):
            nxt = ordered[i + 1]
            if (section_for_rva(pe, f["rva"]) is section_for_rva(pe, nxt["rva"])
                    and nxt["rva"] - f["rva"] <= 0x10000):
                f["end"] = nxt["rva"]
    for f in ordered:
        n = names.get(f["rva"])
        if n:
            f["name"] = n
    return ordered, source


def debug_info(pe):
    info = None
    for d in getattr(pe, "DIRECTORY_ENTRY_DEBUG", None) or []:
        entry = getattr(d, "struct", None)
        if entry is None or getattr(entry, "Type", None) != 2:
            continue
        try:
            size = min(int(entry.SizeOfData), 4096)
            raw = pe.get_data(int(entry.AddressOfRawData), size)
        except Exception:
            continue
        if raw[:4] == b"RSDS" and len(raw) > 24:
            info = dict(pdbPath=raw[24:].split(b"\0")[0].decode("utf-8", "replace")[:260],
                        pdbGuid=raw[4:20].hex(), age=int.from_bytes(raw[20:24], "little"))
            break
        if raw[:4] == b"NB10" and len(raw) > 16:
            info = dict(pdbPath=raw[16:].split(b"\0")[0].decode("utf-8", "replace")[:260],
                        age=int.from_bytes(raw[8:12], "little"))
            break
    return info


def tls_callbacks(pe):
    out = []
    tls = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
    if tls is None:
        return out
    base = int(pe.OPTIONAL_HEADER.ImageBase)
    size = 8 if pe.FILE_HEADER.Machine in (0x8664, 0xaa64) else 4
    try:
        callbacks_va = int(tls.struct.AddressOfCallBacks)
        if not callbacks_va:
            return out
        rva = callbacks_va - base
        for i in range(16):
            raw = pe.get_data(rva + i * size, size)
            if len(raw) < size:
                break
            ptr = int.from_bytes(raw, "little")
            if ptr == 0:
                break
            out.append(dict(rva=ptr - base, va=ptr))
    except Exception:
        pass
    return out


def peinfo_command(path, sha, size, opts):
    target = resolve_companion(path, opts.get("file"))
    if target == path:
        tsha, tsize = sha, size
    else:
        tsha, tsize = read_meta(target)
    import datetime
    import pefile
    with open_pe(target) as pe:
        h, opt = pe.FILE_HEADER, pe.OPTIONAL_HEADER
        base = int(opt.ImageBase)
        is_dll = bool(h.Characteristics & 0x2000)
        sections = []
        for s in pe.sections:
            flags = "".join(c if s.Characteristics & bit else "-" for c, bit in
                            zip("RWX", [0x40000000, 0x80000000, 0x20000000]))
            sections.append(dict(name=label(s.Name), rva=int(s.VirtualAddress),
                                 size=int(s.SizeOfRawData), virtual=int(s.Misc_VirtualSize),
                                 entropy=round(s.get_entropy(), 2), flags=flags))
        _slots, libs = import_slots(pe)
        imports, budget = [], 600
        for dll in libs[:64]:
            symbols = []
            for item in dll["symbols"]:
                if len(symbols) >= 60 or budget <= 0:
                    break
                symbols.append(dict(name=item["name"], iat_rva=item["iat_rva"], iat_va=item["iat_va"]))
                budget -= 1
            imports.append(dict(name=dll["name"], count=len(dll["symbols"]), symbols=symbols))
        exports_all = export_list(pe)
        chars = int(opt.DllCharacteristics)
        protections = [name for bit, name in ((0x40, "ASLR"), (0x20, "HIGH_ENTROPY_VA"),
                                              (0x100, "DEP/NX"), (0x4000, "CFG"))
                       if chars & bit]
        try:
            ts = (datetime.datetime.fromtimestamp(int(h.TimeDateStamp), datetime.timezone.utc).isoformat()
                  if h.TimeDateStamp else None)
        except Exception:
            ts = None
        try:
            dotnet = bool(opt.DATA_DIRECTORY[14].VirtualAddress)
        except Exception:
            dotnet = False
        overlay_start = pe.get_overlay_data_start_offset()
        overlay = max(0, tsize - overlay_start) if overlay_start else 0
        pdata_count = len(getattr(pe, "DIRECTORY_ENTRY_EXCEPTION", None) or [])
        result = dict(
            file=target.name, sha=tsha, bytes=tsize, kind="dll" if is_dll else "exe",
            arch=ARCHES.get(h.Machine, hex(h.Machine)),
            format="PE32+" if opt.Magic == 0x20b else "PE32",
            subsystem="Windows GUI" if opt.Subsystem == 2 else "Windows Console",
            imageBase=base, entryRva=int(opt.AddressOfEntryPoint),
            entryVa=base + int(opt.AddressOfEntryPoint), imageSize=int(opt.SizeOfImage),
            timestamp=ts, linker=f"{opt.MajorLinkerVersion}.{opt.MinorLinkerVersion}",
            protections=protections, dotnet=dotnet, pdb=debug_info(pe),
            tlsCallbacks=tls_callbacks(pe) or None,
            exceptionFunctions=pdata_count or None,
            overlay=overlay or None, sections=sections,
            imports=imports, importTotal=len(libs),
            importSymbols=sum(len(d["symbols"]) for d in libs),
            exports=exports_all[:300], exportTotal=len(exports_all),
            hint="可用 strings 搜索字符串、functions 列出函数、disasm 反汇编指定函数、xrefs 查找引用字符串或导入 API 的代码；file 参数可分析同目录伴随 DLL。",
        )
        if len(libs) > 64 or budget <= 0 or any(len(d["symbols"]) > 60 for d in libs[:64]):
            result["importNote"] = "导入表最多列出 64 个库、每库 60 个符号、共 600 个符号。"
        if len(exports_all) > 300:
            result["exportNote"] = "导出表仅列出前 300 个符号。"
        return result


def strings_command(path, sha, size, opts):
    target = resolve_companion(path, opts.get("file"))
    encoding = opts.get("encoding") or "all"
    if encoding not in ("ascii", "utf16", "all"):
        raise ValueError("encoding 只能是 ascii、utf16 或 all。")
    query = opts.get("query") if isinstance(opts.get("query"), str) else ""
    needle = query.strip().casefold()
    try:
        min_len = int(opts.get("minLength", 4))
    except Exception:
        min_len = 4
    min_len = max(3, min(64, min_len))
    try:
        limit = int(opts.get("limit", 80))
    except Exception:
        limit = 80
    limit = max(1, min(300, limit))
    with open_pe(target) as pe:
        base = int(pe.OPTIONAL_HEADER.ImageBase)
        sections = [(int(s.PointerToRawData), int(s.PointerToRawData) + int(s.SizeOfRawData),
                     int(s.VirtualAddress)) for s in pe.sections]
        machine = pe.FILE_HEADER.Machine

    def to_rva(offset):
        for start, end, va in sections:
            if start <= offset < end:
                return va + offset - start
        return None

    patterns = []
    if encoding in ("ascii", "all"):
        patterns.append(("ascii", re.compile(rb"[\x20-\x7e]{%d,}" % min_len)))
    if encoding in ("utf16", "all"):
        patterns.append(("utf16le", re.compile(
            rb"(?:[\x20-\x7e]\x00|[\x00-\xff][\x4e-\x9f]){%d,}" % min_len)))
    import mmap
    matched, items = 0, []
    with target.open("rb") as f:
        try:
            mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        except ValueError:
            mm = None
        if mm is not None:
            try:
                for kind, pattern in patterns:
                    for m in pattern.finditer(mm):
                        if kind == "utf16le" and m.start() % 2 != 0:
                            continue
                        raw = m.group()
                        text = raw.decode("ascii") if kind == "ascii" else raw.decode("utf-16le", "replace")
                        if len(text.strip()) < min_len:
                            continue
                        if needle and needle not in text.casefold():
                            continue
                        matched += 1
                        if len(items) < limit:
                            rva = to_rva(m.start())
                            item = dict(rva=rva, offset=m.start(), encoding=kind,
                                        text=text[:320] + ("…" if len(text) > 320 else ""))
                            if rva is not None:
                                item["va"] = base + rva
                            items.append(item)
            finally:
                mm.close()
    result = dict(file=target.name, arch=ARCHES.get(machine, hex(machine)), query=query or None,
                  encoding=encoding, total=matched, returned=len(items),
                  truncated=matched > len(items), items=items,
                  hint="把字符串的 rva 或 va 传给 xrefs 可定位引用它的代码，再用 disasm 查看函数汇编。")
    return result


def functions_command(path, sha, size, opts):
    target = resolve_companion(path, opts.get("file"))
    with open_pe(target) as pe:
        base = int(pe.OPTIONAL_HEADER.ImageBase)
        arch = ARCHES.get(pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine))
        funcs, source = function_table(pe)
    query = opts.get("query") if isinstance(opts.get("query"), str) else ""
    needle = query.strip().casefold()
    matched = []
    for f in funcs:
        if needle:
            name = (f.get("name") or "").casefold()
            texts = (name, format(f["rva"], "x"), "sub_" + format(f["rva"], "x"),
                     "0x" + format(f["rva"], "x"))
            if not any(needle in t for t in texts):
                continue
        matched.append(f)
    try:
        offset = max(0, int(opts.get("offset", 0)))
    except Exception:
        offset = 0
    try:
        limit = int(opts.get("limit", 100))
    except Exception:
        limit = 100
    limit = max(1, min(500, limit))
    page = matched[offset: offset + limit]
    items = []
    for f in page:
        item = dict(rva=f["rva"], va=base + f["rva"])
        if f.get("end") and f["end"] > f["rva"]:
            item["size"] = f["end"] - f["rva"]
        if f.get("name"):
            item["name"] = f["name"]
        items.append(item)
    result = dict(file=target.name, arch=arch, source=source, total=len(funcs),
                  matched=len(matched), offset=offset, functions=items,
                  truncated=offset + len(items) < len(matched),
                  hint="用 disasm 的 rva/symbol 查看函数汇编；用 xrefs 定位引用导入 API 或字符串的代码。")
    if source != "exception-directory":
        result["note"] = "未发现 x64 异常表（x86 样本或缺少 .pdata）：函数由导出、入口和直接调用目标推断，可能不完整。"
    return result


def disasm_command(path, sha, size, opts):
    target = resolve_companion(path, opts.get("file"))
    with open_pe(target) as pe:
        base = int(pe.OPTIONAL_HEADER.ImageBase)
        machine = pe.FILE_HEADER.Machine
        bits = 64 if machine == 0x8664 else 32 if machine == 0x14c else 0
        arch = ARCHES.get(machine, hex(machine))
        md = make_disassembler(pe)
        funcs, _source = function_table(pe)
        exports = export_list(pe)
        iat_map, _libs = import_slots(pe)
        named = named_addresses(pe, funcs, exports)
        symbol = opts.get("symbol") if isinstance(opts.get("symbol"), str) else ""
        rva_value = opts.get("rva")
        if symbol.strip():
            want = symbol.strip()
            match = None
            for e in exports:
                if e["name"].casefold() == want.casefold() or ("#" + str(e["ordinal"])) == want:
                    match = e
                    break
            if match is None:
                raise ValueError("未找到导出符号 " + want + "，可用 functions 或 info 查看函数与导出列表。")
            if match.get("forwarder"):
                raise ValueError("符号 " + match["name"] + " 是转发导出：" + match["forwarder"])
            start_rva = match["rva"]
            start_va = match["va"]
        elif rva_value is not None:
            n = parse_int_value(rva_value, "rva")
            size_of_image = int(pe.OPTIONAL_HEADER.SizeOfImage)
            start_va = n if base <= n < base + size_of_image else base + n
            start_rva = start_va - base
        else:
            start_rva = int(pe.OPTIONAL_HEADER.AddressOfEntryPoint or 0)
            start_va = base + start_rva
        if not is_executable_rva(pe, start_rva):
            raise ValueError("RVA 0x%x 不在可执行区段内，无法反汇编。" % start_rva)
        containing = None
        for f in funcs:
            end = f.get("end")
            if f["rva"] == start_rva or (end is not None and f["rva"] <= start_rva < end):
                containing = f
                break
        want_function = bool(opts.get("function"))
        try:
            count = int(opts.get("count", 80))
        except Exception:
            count = 80
        count = max(1, min(400, count))
        stop_rva = None
        stop_on_ret = False
        func_info = None
        if want_function:
            if containing is not None:
                func_info = dict(rva=containing["rva"], va=base + containing["rva"])
                if containing.get("name"):
                    func_info["name"] = containing["name"]
                if containing.get("end"):
                    stop_rva = containing["end"]
                    func_info["end_rva"] = stop_rva
                else:
                    stop_on_ret = True
            else:
                func_info = dict(rva=start_rva, va=start_va)
                stop_on_ret = True
        max_len = count * 15 + 16
        if stop_rva is not None:
            max_len = min(max_len, max(16, stop_rva - start_rva))
        code = section_bytes_from_rva(pe, start_rva, max_len)
        if not code:
            raise ValueError("该地址没有可读取的代码字节。")
        lines, truncated = [], False
        for insn in md.disasm(code, start_va):
            rva = insn.address - base
            if stop_rva is not None and rva >= stop_rva:
                break
            if len(lines) >= count:
                truncated = True
                break
            text = (insn.mnemonic + (" " + insn.op_str if insn.op_str else "")).strip()
            item = dict(rva=rva, va=insn.address, bytes=bytes(insn.bytes).hex(), asm=text)
            comment = annotate_instruction(insn, bits, iat_map, named)
            if comment:
                item["comment"] = comment
            if stop_on_ret and insn.mnemonic == "int3" and lines:
                break
            lines.append(item)
            if stop_on_ret and insn.mnemonic.startswith("ret"):
                break
        if not lines:
            raise ValueError("无法在该地址解码指令，请确认 RVA 是代码起始或指令边界。")
        result = dict(file=target.name, arch=arch, start=dict(rva=start_rva, va=start_va),
                      count=len(lines), instructions=lines, truncated=truncated,
                      hint="可用 xrefs 反查引用该函数或其中地址的调用方；注释里的「导入」表示 IAT 调用。")
        if func_info is not None:
            result["function"] = func_info
        if stop_on_ret:
            result["note"] = "该函数没有异常表边界，遇到 ret 或填充字节即停止。"
        return result


def resolve_xref_targets(value, base, image_size, libs, exports):
    if value is None or value == "":
        raise ValueError("xrefs 需要 target：导入符号（如 KERNEL32.dll!Sleep）、导出函数名或地址/RVA。")
    if isinstance(value, str):
        text = value.strip()
        if "!" in text:
            dll_part, sym = text.split("!", 1)
            dll_want = dll_part.strip().casefold()
            matches = []
            for dll in libs:
                dname = dll["name"].casefold()
                if dname == dll_want or dname.removesuffix(".dll") == dll_want.removesuffix(".dll"):
                    for item in dll["symbols"]:
                        if item["name"].casefold() == sym.strip().casefold():
                            matches.append(item["iat_va"])
            if not matches:
                raise ValueError("导入表中未找到 " + text + "。")
            return sorted(set(matches)), "导入 " + text
        matches = [item["iat_va"] for dll in libs for item in dll["symbols"]
                   if item["name"].casefold() == text.casefold()]
        if matches:
            return sorted(set(matches)), "导入 " + text
        ex = [e for e in exports if e.get("va") is not None and e["name"].casefold() == text.casefold()]
        if ex:
            return [ex[0]["va"]], "导出 " + ex[0]["name"]
        n = parse_int_value(text, "target")
    else:
        n = parse_int_value(value, "target")
    va = n if base <= n < base + image_size else base + n
    return [va], "地址 0x%x" % va


def xrefs_command(path, sha, size, opts):
    target = resolve_companion(path, opts.get("file"))
    with open_pe(target) as pe:
        machine = pe.FILE_HEADER.Machine
        if machine not in (0x8664, 0x14c):
            raise ValueError("交叉引用扫描目前仅支持 x86 / x64 样本。")
        base = int(pe.OPTIONAL_HEADER.ImageBase)
        bits = 64 if machine == 0x8664 else 32
        md = make_disassembler(pe)
        _slots, libs = import_slots(pe)
        exports = export_list(pe)
        targets, target_label = resolve_xref_targets(
            opts.get("target"), base, int(pe.OPTIONAL_HEADER.SizeOfImage), libs, exports)
        target_set = set(targets)
        funcs, source = function_table(pe)
        try:
            limit = int(opts.get("limit", 50))
        except Exception:
            limit = 50
        limit = max(1, min(200, limit))
        regions = []
        for i, f in enumerate(funcs):
            start = f["rva"]
            end = f.get("end")
            if not end:
                nxt = funcs[i + 1]["rva"] if i + 1 < len(funcs) else start + 0x400
                end = min(nxt, start + 0x10000)
            end = min(end, start + 0x10000)
            if end > start:
                regions.append((start, end, f))
        hits, seen, scanned = [], set(), 0
        truncated = False
        max_insns = 2000000
        for start, end, f in regions:
            s = section_for_rva(pe, start)
            if s is None or not (s.Characteristics & 0x20000000):
                continue
            code = section_bytes_from_rva(pe, start, end - start)
            if not code:
                continue
            for insn in md.disasm(code, base + start):
                scanned += 1
                if scanned > max_insns:
                    truncated = True
                    break
                imms, mems = instruction_refs(insn, bits)
                if not target_set.intersection(imms) and not target_set.intersection(mems):
                    continue
                rva = insn.address - base
                key = rva
                if key in seen:
                    continue
                seen.add(key)
                text = (insn.mnemonic + (" " + insn.op_str if insn.op_str else "")).strip()
                hit = dict(from_rva=rva, from_va=insn.address, asm=text,
                           function=dict(rva=f["rva"], va=base + f["rva"]))
                if f.get("name"):
                    hit["function"]["name"] = f["name"]
                hits.append(hit)
                if len(hits) >= limit:
                    truncated = True
                    break
            if truncated:
                break
        result = dict(file=target.name, arch=ARCHES.get(machine, hex(machine)),
                      target=dict(vas=targets, label=target_label),
                      scanned_instructions=scanned, matched=len(hits),
                      references=hits, truncated=truncated,
                      hint="用 disasm 指定命中处的 rva（或 function.rva）查看函数汇编上下文。")
        if not hits:
            result["note"] = "未在扫描的函数代码中找到对该地址的直接引用（可能是间接引用、运行时计算，或仅作为数据使用）。"
        elif truncated:
            result["note"] = "达到返回条数或扫描指令上限，可能还有更多引用。"
        return result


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


# ---------- 进程窗口枚举与 UI 截图（ctypes + GDI，无额外依赖） ----------
SHOT_MAX_WINDOWS = 8
SHOT_MAX_LIST = 64
SHOT_MAX_SIDE = 16384
SHOT_MAX_PIXELS = 64_000_000


def _shot_int(value, name):
    if isinstance(value, bool):
        raise ValueError(f"{name} 参数格式无效。")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        try:
            return int(text, 0)
        except Exception:
            pass
    raise ValueError(f"{name} 参数格式无效。")


def _screenshot_api():
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)
    # 按显示器 DPI 感知，避免高分屏下窗口坐标和截图尺寸错位。
    try:
        ctypes.WinDLL("shcore").SetProcessDpiAwareness(2)
    except Exception:
        try:
            user32.SetProcessDPIAware()
        except Exception:
            pass
    user32.IsWindow.argtypes = [ctypes.c_void_p]
    user32.IsWindow.restype = wintypes.BOOL
    user32.IsWindowVisible.argtypes = [ctypes.c_void_p]
    user32.IsWindowVisible.restype = wintypes.BOOL
    user32.IsIconic.argtypes = [ctypes.c_void_p]
    user32.IsIconic.restype = wintypes.BOOL
    user32.GetWindowTextW.argtypes = [ctypes.c_void_p, wintypes.LPWSTR, ctypes.c_int]
    user32.GetWindowTextW.restype = ctypes.c_int
    user32.GetClassNameW.argtypes = [ctypes.c_void_p, wintypes.LPWSTR, ctypes.c_int]
    user32.GetClassNameW.restype = ctypes.c_int
    user32.GetWindowThreadProcessId.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD)]
    user32.GetWindowThreadProcessId.restype = wintypes.DWORD
    user32.GetWindowRect.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.RECT)]
    user32.GetWindowRect.restype = wintypes.BOOL
    user32.GetForegroundWindow.restype = ctypes.c_void_p
    user32.ShowWindow.argtypes = [ctypes.c_void_p, ctypes.c_int]
    user32.ShowWindow.restype = wintypes.BOOL
    user32.PrintWindow.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wintypes.UINT]
    user32.PrintWindow.restype = wintypes.BOOL
    user32.GetDC.argtypes = [ctypes.c_void_p]
    user32.GetDC.restype = ctypes.c_void_p
    user32.ReleaseDC.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    user32.ReleaseDC.restype = ctypes.c_int
    gdi32.CreateCompatibleDC.argtypes = [ctypes.c_void_p]
    gdi32.CreateCompatibleDC.restype = ctypes.c_void_p
    gdi32.DeleteDC.argtypes = [ctypes.c_void_p]
    gdi32.DeleteDC.restype = wintypes.BOOL
    gdi32.SelectObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    gdi32.SelectObject.restype = ctypes.c_void_p
    gdi32.DeleteObject.argtypes = [ctypes.c_void_p]
    gdi32.DeleteObject.restype = wintypes.BOOL
    gdi32.BitBlt.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                             ctypes.c_void_p, ctypes.c_int, ctypes.c_int, wintypes.DWORD]
    gdi32.BitBlt.restype = wintypes.BOOL
    return ctypes, wintypes, user32, gdi32


def _enum_process_windows(pid):
    ctypes, wintypes, user32, _gdi32 = _screenshot_api()
    found = []
    foreground = int(user32.GetForegroundWindow() or 0)
    callback_type = ctypes.WINFUNCTYPE(wintypes.BOOL, ctypes.c_void_p, wintypes.LPARAM)

    def visit(hwnd, _lparam):
        h = int(hwnd or 0)
        if not h or not user32.IsWindowVisible(h):
            return True
        owner = wintypes.DWORD()
        if not user32.GetWindowThreadProcessId(h, ctypes.byref(owner)) or owner.value != pid:
            return True
        rect = wintypes.RECT()
        if not user32.GetWindowRect(h, ctypes.byref(rect)):
            return True
        width = rect.right - rect.left
        height = rect.bottom - rect.top
        if width <= 0 or height <= 0:
            return True
        title = ctypes.create_unicode_buffer(1024)
        user32.GetWindowTextW(h, title, 1024)
        klass = ctypes.create_unicode_buffer(256)
        user32.GetClassNameW(h, klass, 256)
        found.append({
            "_hwnd": h,
            "_area": width * height,
            "hwnd": f"0x{h:X}",
            "title": title.value,
            "class": klass.value,
            "rect": {"left": rect.left, "top": rect.top, "right": rect.right, "bottom": rect.bottom,
                     "width": width, "height": height},
            "minimized": bool(user32.IsIconic(h)),
            "foreground": h == foreground,
        })
        return True

    user32.EnumWindows.argtypes = [callback_type, wintypes.LPARAM]
    user32.EnumWindows.restype = wintypes.BOOL
    user32.EnumWindows(callback_type(visit), 0)
    found.sort(key=lambda item: (item["minimized"], -item["_area"]))
    for item in found:
        item.pop("_hwnd", None)
        item.pop("_area", None)
    return found


def _write_png(path, bgra, width, height):
    import struct
    import zlib

    stride = width * 4
    raw = bytearray()
    for y in range(height):
        row = bgra[y * stride:(y + 1) * stride]
        rgb = bytearray(width * 3)
        rgb[0::3] = row[2::4]
        rgb[1::3] = row[1::4]
        rgb[2::3] = row[0::4]
        raw.append(0)
        raw.extend(rgb)

    def chunk(tag, data):
        body = tag + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)

    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(bytes(raw), 6))
        + chunk(b"IEND", b"")
    )
    path.write_bytes(png)


def _capture_window(hwnd, restore=False):
    ctypes, wintypes, user32, gdi32 = _screenshot_api()
    if not user32.IsWindow(hwnd):
        raise ValueError("窗口句柄已失效。")
    restored = False
    if user32.IsIconic(hwnd):
        if not restore:
            raise ValueError("窗口已最小化，无法直接截图；请先恢复窗口，或传入 restore:true 让脚本恢复窗口后截图。")
        user32.ShowWindow(hwnd, 9)  # SW_RESTORE
        restored = True
        time.sleep(0.25)
    rect = wintypes.RECT()
    if not user32.GetWindowRect(hwnd, ctypes.byref(rect)):
        raise ValueError("无法读取窗口矩形。")
    width = rect.right - rect.left
    height = rect.bottom - rect.top
    if width <= 0 or height <= 0:
        raise ValueError("窗口尺寸无效，无法截图。")
    if width > SHOT_MAX_SIDE or height > SHOT_MAX_SIDE or width * height > SHOT_MAX_PIXELS:
        raise ValueError(f"窗口尺寸过大（{width}x{height}），超过安全限制。")

    class BITMAPINFOHEADER(ctypes.Structure):
        _fields_ = [
            ("biSize", wintypes.DWORD), ("biWidth", wintypes.LONG), ("biHeight", wintypes.LONG),
            ("biPlanes", wintypes.WORD), ("biBitCount", wintypes.WORD), ("biCompression", wintypes.DWORD),
            ("biSizeImage", wintypes.DWORD), ("biXPelsPerMeter", wintypes.LONG),
            ("biYPelsPerMeter", wintypes.LONG), ("biClrUsed", wintypes.DWORD),
            ("biClrImportant", wintypes.DWORD),
        ]

    class BITMAPINFO(ctypes.Structure):
        _fields_ = [("bmiHeader", BITMAPINFOHEADER), ("bmiColors", wintypes.DWORD * 3)]

    gdi32.CreateDIBSection.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(BITMAPINFO), wintypes.UINT,
        ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p, wintypes.DWORD,
    ]
    gdi32.CreateDIBSection.restype = ctypes.c_void_p

    screen = user32.GetDC(None)
    if not screen:
        raise ValueError("无法获取屏幕设备上下文。")
    mem = gdi32.CreateCompatibleDC(screen)
    bitmap = None
    old = None
    try:
        if not mem:
            raise ValueError("无法创建内存设备上下文。")
        info = BITMAPINFO()
        info.bmiHeader.biSize = ctypes.sizeof(BITMAPINFOHEADER)
        info.bmiHeader.biWidth = width
        info.bmiHeader.biHeight = -height  # 负数表示自上而下存储
        info.bmiHeader.biPlanes = 1
        info.bmiHeader.biBitCount = 32
        info.bmiHeader.biCompression = 0  # BI_RGB
        bits = ctypes.c_void_p()
        bitmap = gdi32.CreateDIBSection(screen, ctypes.byref(info), 0, ctypes.byref(bits), None, 0)
        if not bitmap or not bits.value:
            raise ValueError("无法创建截图位图。")
        old = gdi32.SelectObject(mem, bitmap)
        method = "PrintWindow"
        ok = bool(user32.PrintWindow(hwnd, mem, 2))  # PW_RENDERFULLCONTENT
        data = ctypes.string_at(bits.value, width * height * 4) if ok else b""
        blank = (not data) or (not any(data[0::4]) and not any(data[1::4]) and not any(data[2::4]))
        if not ok or blank:
            # 回退：从屏幕按窗口矩形 BitBlt（要求窗口可见且不被遮挡；SWP 硬件加速画面可能仍为黑）。
            method = "BitBlt"
            ok2 = bool(gdi32.BitBlt(mem, 0, 0, width, height, screen, rect.left, rect.top,
                                    0x00CC0020 | 0x40000000))
            if not ok2:
                raise ValueError("PrintWindow 失败且屏幕回退也失败；窗口可能被隐藏、最小化或位于受保护桌面。")
            data = ctypes.string_at(bits.value, width * height * 4)
        return data, width, height, method, restored
    finally:
        if old:
            gdi32.SelectObject(mem, old)
        if bitmap:
            gdi32.DeleteObject(bitmap)
        if mem:
            gdi32.DeleteDC(mem)
        user32.ReleaseDC(None, screen)


def _shot_output_path(root, opts, pid, hwnd, count):
    if opts.get("out") not in (None, ""):
        path = Path(str(opts.get("out")))
        if path.suffix.lower() != ".png":
            raise ValueError("out 必须是 .png 文件路径。")
        if not path.is_absolute():
            path = root / path
        if count > 1:
            path = path.with_name(path.stem + "-0x%x" % hwnd + path.suffix)
        path.parent.mkdir(parents=True, exist_ok=True)
        return path
    case = opts.get("case")
    if case in (None, ""):
        raise ValueError("需要提供 case（任务 ID）或 out（PNG 输出路径）。")
    case_id = str(case).strip()
    if not re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", case_id):
        raise ValueError("任务 ID 无效。")
    folder = root / "cases" / case_id
    if not folder.is_dir():
        raise ValueError("找不到任务目录，请确认 case 参数为当前任务 ID。")
    shots = folder / "screenshots"
    shots.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S") + "-%03d" % int((time.time() % 1) * 1000)
    return shots / f"shot-{stamp}-{pid}-0x{hwnd:x}.png"


def screenshot_command(opts):
    pid = _shot_int(opts.get("pid"), "pid")
    if pid <= 0:
        raise ValueError("需要提供有效的 pid（目标进程 ID）。")
    windows = _enum_process_windows(pid)
    listed = windows[:SHOT_MAX_LIST]
    base = {
        "pid": pid,
        "windows": listed,
        **({"windowsTruncated": True} if len(windows) > len(listed) else {}),
        "screenshots": [],
        "note": "仅截取指定 PID 的可见顶层窗口；最小化、管理员/受保护进程、UAC 安全桌面或独占/硬件加速画面可能失败或全黑。截图是运行时 UI 观察，不能证明内部函数被调用。",
    }
    if opts.get("list"):
        return base
    if not windows:
        raise ValueError(f"进程 {pid} 没有可见的顶层窗口（可能已退出、最小化到托盘或窗口属于其他进程）。")
    hwnd_opt = opts.get("hwnd")
    title_opt = opts.get("title")
    if hwnd_opt not in (None, ""):
        target_hwnd = _shot_int(hwnd_opt, "hwnd")
        match = next((w for w in windows if w["hwnd"] == f"0x{target_hwnd:X}"), None)
        if not match:
            raise ValueError(f"进程 {pid} 没有可见顶层窗口 hwnd=0x{target_hwnd:X}；可先用 list:true 查看窗口列表。")
        targets = [match]
    elif title_opt not in (None, ""):
        query = str(title_opt).strip().lower()
        if not query:
            raise ValueError("title 不能为空。")
        matches = [w for w in windows if query in w["title"].lower()]
        if not matches:
            names = "、".join((w["title"] or w["class"])[:40] for w in windows[:8])
            raise ValueError(f"没有标题包含「{title_opt}」的窗口；现有窗口：{names}")
        if len(matches) > 1 and not opts.get("all"):
            picks = "；".join(f"{w['hwnd']} {w['title'][:40]}" for w in matches[:6])
            raise ValueError(f"有 {len(matches)} 个窗口匹配标题，请传 hwnd 或 all:true：{picks}")
        targets = matches
    elif opts.get("all"):
        targets = windows
    else:
        targets = [windows[0]]
    truncated = len(targets) > SHOT_MAX_WINDOWS
    targets = targets[:SHOT_MAX_WINDOWS]
    root = Path(__file__).resolve().parent
    case_provided = opts.get("case") not in (None, "") or opts.get("out") not in (None, "")
    restore = bool(opts.get("restore"))
    created = []
    errors = []
    for target in targets:
        hwnd = int(target["hwnd"], 16)
        try:
            if not restore and target.get("minimized"):
                raise ValueError("窗口已最小化，无法直接截图；请先恢复窗口或传入 restore:true。")
            if not case_provided:
                _shot_output_path(root, opts, pid, hwnd, len(targets))
            path = _shot_output_path(root, opts, pid, hwnd, len(targets))
            data, width, height, method, restored = _capture_window(hwnd, restore=restore)
            _write_png(path, data, width, height)
            try:
                shown = path.resolve().relative_to(root).as_posix()
            except ValueError:
                shown = str(path.resolve())
            created.append({
                "file": shown,
                "hwnd": target["hwnd"],
                "title": target["title"],
                "class": target["class"],
                "width": width,
                "height": height,
                "bytes": path.stat().st_size,
                "method": method,
                **({"restored": True} if restored else {}),
            })
        except Exception as err:
            errors.append({"hwnd": target["hwnd"], "title": target["title"], "error": str(err)})
    if not created:
        detail = errors[0]["error"] if errors else "未截取到窗口"
        raise ValueError(detail)
    result = {**base, "screenshots": created}
    if errors:
        result["errors"] = errors
    if truncated:
        result["truncated"] = True
    return result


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

    scripts = {}
    events = []
    events_lock = threading.Lock()

    def push_event(script_id, kind, payload):
        if isinstance(payload, str):
            text = payload
        else:
            try:
                text = json.dumps(payload, ensure_ascii=False, default=str)
            except Exception:
                text = str(payload)
        with events_lock:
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
                        info["binary_base64"] = base64.b64encode(raw).decode("ascii")
                        info["binary_bytes"] = len(raw)
                        payload = info
                    except Exception:
                        pass
                push_event(script_id, "send", payload)
            elif kind == "error":
                push_event(script_id, "error", dict(
                    description=str(message.get("description", "脚本错误")),
                    stack=str(message.get("stack", ""))))
        return on_message

    def drain_events():
        with events_lock:
            out = list(events)
            events.clear()
        return out

    def emit_events():
        pending = drain_events()
        if pending:
            print(json.dumps({"events": pending}, ensure_ascii=False), flush=True)

    def run_script_command(command):
        cmd = command.get("cmd")
        sid = str(command.get("id", ""))[:16]
        if cmd == "inject":
            source = command.get("source")
            if not sid or not isinstance(source, str) or not source.strip():
                return dict(cmd="inject", id=sid, ok=False, error="脚本为空。")
            if sid in scripts and scripts[sid]["active"]:
                return dict(cmd="inject", id=sid, ok=False, error="脚本编号已存在。")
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
        if cmd == "trigger":
            action = command.get("action")
            if not sid or not isinstance(action, str) or not action.strip():
                return dict(cmd="trigger", id=sid, ok=False, error="缺少按钮动作。")
            input_value = command.get("input")
            if input_value is not None and not isinstance(input_value, str):
                return dict(cmd="trigger", id=sid, ok=False, error="按钮输入必须是文本。")
            if isinstance(input_value, str) and len(input_value) > 4000:
                return dict(cmd="trigger", id=sid, ok=False, error="输入内容不能超过 4000 个字符。")
            entry = scripts.get(sid)
            if not entry or not entry["active"]:
                return dict(cmd="trigger", id=sid, ok=False, error="脚本未在运行。")
            try:
                payload = {"type": "action", "action": action}
                if input_value is not None:
                    payload["args"] = input_value
                entry["script"].post(payload)
            except Exception as err:
                return dict(cmd="trigger", id=sid, ok=False,
                            error=(type(err).__name__ + " · " + str(err))[:400])
            return dict(cmd="trigger", id=sid, ok=True)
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
            # 单独线程读取命令，主循环在等待命令期间也能持续把脚本事件实时推送出去。
            incoming = queue.Queue()

            def read_commands():
                try:
                    for raw in sys.stdin:
                        incoming.put(raw.strip())
                except Exception:
                    pass
                finally:
                    incoming.put(None)

            threading.Thread(target=read_commands, daemon=True).start()
            while True:
                if command is None:
                    # 空闲：立即推送积压事件，然后短暂等待下一条命令。
                    emit_events()
                    try:
                        raw = incoming.get(timeout=0.05)
                    except queue.Empty:
                        continue
                    if raw is None:
                        return None
                    command = parse_command(raw)
                    if command is None:
                        # Lost the workbench. Detach without closing a running application.
                        return None
                    continue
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
                # 命令产生的脚本事件先于结果回传，保证主机按顺序看到事件。
                emit_events()
                result = dict(sha=sha, pid=pid, frida=frida.__version__, mode="spawn",
                              interactive=True, status=status, samples=count,
                              first=first, last=last, elapsed=round((time.monotonic() - start) * 1000))
                if inject_result is not None:
                    result["inject"] = inject_result
                if status != "running":
                    for entry in scripts.values():
                        entry["active"] = False
                    return result
                print(json.dumps({"result": result}, ensure_ascii=False), flush=True)
                command = None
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
        if isinstance(obj, dict) and obj.get("cmd") in ("inject", "unload", "trigger"):
            return obj
    return None

def main():
    command = sys.argv[1]
    if command == "pick":
        return pick()
    if command == "shot":
        try:
            opts = json.loads(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2] else {}
        except Exception:
            raise ValueError("截图参数格式无效。")
        if not isinstance(opts, dict):
            raise ValueError("截图参数格式无效。")
        return screenshot_command(opts)
    path, sha, size = read_target(sys.argv[2])
    if command == "static":
        return inspect(path, sha, size)
    if command in ("peinfo", "strings", "functions", "disasm", "xrefs"):
        try:
            opts = json.loads(sys.argv[3]) if len(sys.argv) > 3 and sys.argv[3] else {}
        except Exception:
            raise ValueError("静态分析参数格式无效。")
        if not isinstance(opts, dict):
            raise ValueError("静态分析参数格式无效。")
        return {"peinfo": peinfo_command, "strings": strings_command, "functions": functions_command,
                "disasm": disasm_command, "xrefs": xrefs_command}[command](path, sha, size, opts)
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
