"""从运行中的微信(Weixin.exe)进程提取数据库密钥。

支持:
- 微信 4.1+ : Config.Cipher 运行时扫描（XOR 解码候选密钥后 HMAC 校验）
- 微信 4.0.x : 内存中 x'<enc_key><salt>' 明文 raw key 扫描

Config.Cipher 扫描逻辑参考 MIT 项目:
https://github.com/TANGandXUE/wcdb-key-tool
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import json
import re
import struct
import subprocess
import time
from collections import defaultdict
from hashlib import pbkdf2_hmac
from hmac import compare_digest, new as hmac_new
from pathlib import Path
from typing import Callable

PAGE_SZ = 4096
SALT_SZ = 16
KEY_SZ = 32
RESERVE_SZ = 80

MEM_COMMIT = 0x1000
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
READABLE = {0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80}

HEX_RE = re.compile(rb"x'([0-9a-fA-F]{64,192})'")
CONFIG_CIPHER_NAME = b"com.Tencent.WCDB.Config.Cipher"
CONFIG_XOR_MASK = bytes.fromhex(
    "d2c7442458020000004889442450488b"
    "450048844c2448488944254048584c24"
)
CONFIG_LITERAL_RE = re.compile(rb"[xX]'([0-9a-fA-F]{64,192})'")
MAX_USER_ADDRESS = 0x0000_8000_0000_0000
CONFIG_BLOB_MAX = 1024

kernel32 = ctypes.windll.kernel32


class MBI(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_uint64),
        ("AllocationBase", ctypes.c_uint64),
        ("AllocationProtect", wt.DWORD),
        ("_pad1", wt.DWORD),
        ("RegionSize", ctypes.c_uint64),
        ("State", wt.DWORD),
        ("Protect", wt.DWORD),
        ("Type", wt.DWORD),
        ("_pad2", wt.DWORD),
    ]


def derive_mac_key(enc_key: bytes, salt: bytes) -> bytes:
    mac_salt = bytes(b ^ 0x3A for b in salt)
    return pbkdf2_hmac("sha512", enc_key, mac_salt, 2, dklen=KEY_SZ)


def verify_key_for_db(enc_key: bytes, page1: bytes) -> bool:
    if len(page1) < PAGE_SZ:
        return False
    salt = page1[:SALT_SZ]
    mac_key = derive_mac_key(enc_key, salt)
    hmac_data = page1[SALT_SZ : PAGE_SZ - RESERVE_SZ + 16]
    stored = page1[PAGE_SZ - 64 : PAGE_SZ]
    hm = hmac_new(mac_key, hmac_data, "sha512")
    hm.update(struct.pack("<I", 1))
    return compare_digest(hm.digest(), stored)


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def get_weixin_pids() -> list[int]:
    try:
        out = subprocess.check_output(
            ["tasklist", "/FI", "IMAGENAME eq Weixin.exe", "/FO", "CSV", "/NH"],
            text=True,
            encoding="gbk",
            errors="ignore",
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except Exception:
        return []
    pids: list[tuple[int, int]] = []
    for line in out.splitlines():
        line = line.strip().strip('"')
        if not line or "Weixin.exe" not in line:
            continue
        parts = [p.strip().strip('"') for p in line.split('","')]
        if len(parts) < 5:
            parts = [p.strip().strip('"') for p in line.split(",")]
        try:
            pid = int(parts[1])
            mem_raw = parts[4].replace(" K", "").replace(",", "").replace(" ", "")
            mem = int(mem_raw) if mem_raw.isdigit() else 0
            pids.append((mem, pid))
        except (ValueError, IndexError):
            continue
    pids.sort(reverse=True)
    return [pid for _, pid in pids]


def enum_regions(handle) -> list[tuple[int, int]]:
    mbi = MBI()
    address = 0
    regions: list[tuple[int, int]] = []
    while address < 0x7FFFFFFFFFFF:
        if not kernel32.VirtualQueryEx(
            handle, ctypes.c_uint64(address), ctypes.byref(mbi), ctypes.sizeof(mbi)
        ):
            break
        if (
            mbi.State == MEM_COMMIT
            and mbi.Protect in READABLE
            and 0 < mbi.RegionSize < 500 * 1024 * 1024
        ):
            regions.append((mbi.BaseAddress, mbi.RegionSize))
        nxt = mbi.BaseAddress + mbi.RegionSize
        if nxt <= address:
            break
        address = nxt
    return regions


def read_mem(handle, base: int, size: int) -> bytes | None:
    buf = ctypes.create_string_buffer(size)
    n = ctypes.c_size_t(0)
    if kernel32.ReadProcessMemory(
        handle, ctypes.c_uint64(base), buf, size, ctypes.byref(n)
    ):
        return buf.raw[: n.value]
    return None


def collect_db_files(db_dir: Path) -> tuple[list[tuple], dict[str, list[str]]]:
    db_files = []
    salt_to_dbs: dict[str, list[str]] = defaultdict(list)
    for path in sorted(Path(db_dir).rglob("*.db")):
        if path.name.endswith(("-wal", "-shm")):
            continue
        try:
            size = path.stat().st_size
        except OSError:
            continue
        if size < PAGE_SZ:
            continue
        try:
            with open(path, "rb") as f:
                page1 = f.read(PAGE_SZ)
        except OSError:
            continue
        salt_hex = page1[:SALT_SZ].hex()
        rel = str(path.relative_to(db_dir)).replace("/", "\\")
        db_files.append((rel, str(path), size, salt_hex, page1))
        salt_to_dbs[salt_hex].append(rel)
    return db_files, salt_to_dbs


def _xor_repeat(data: bytes, mask: bytes) -> bytes:
    return bytes(v ^ mask[i % len(mask)] for i, v in enumerate(data))


def _u64(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 8 > len(data):
        return 0
    return struct.unpack_from("<Q", data, offset)[0]


def _probable_key(data: bytes) -> bool:
    return (
        len(data) == KEY_SZ
        and len(set(data)) >= 15
        and data not in {b"\x00" * KEY_SZ, b"\xff" * KEY_SZ}
    )


def _iter_chunks(regions, handle, chunk_size=2 * 1024 * 1024, overlap=0):
    for base, size in regions:
        offset = 0
        tail = b""
        tail_base = base
        while offset < size:
            cur = min(chunk_size, size - offset)
            chunk = read_mem(handle, base + offset, cur) or b""
            data_base = tail_base if tail else base + offset
            data = tail + chunk
            if data:
                yield data_base, data
                if overlap:
                    tail = data[-overlap:]
                    tail_base = data_base + max(0, len(data) - len(tail))
                else:
                    tail = b""
                    tail_base = base + offset + cur
            else:
                tail = b""
                tail_base = base + offset + cur
            offset += cur


def _find_needle(regions, handle, needle: bytes) -> set[int]:
    addrs: set[int] = set()
    overlap = max(0, len(needle) - 1)
    for data_base, hay in _iter_chunks(regions, handle, overlap=overlap):
        pos = hay.find(needle)
        while pos >= 0:
            addrs.add(data_base + pos)
            pos = hay.find(needle, pos + 1)
    return addrs


def _config_key_candidates(blob: bytes) -> list[tuple[str, str | None]]:
    if not blob or len(blob) > CONFIG_BLOB_MAX:
        return []
    decoded = _xor_repeat(blob, CONFIG_XOR_MASK)
    out: list[tuple[str, str | None]] = []
    seen: set[tuple[str, str | None]] = set()
    for match in CONFIG_LITERAL_RE.finditer(decoded):
        run = match.group(1).decode("ascii").lower()
        starts = [0]
        if len(run) > 96:
            starts.extend(range(0, len(run) - 63, 32))
            starts.append(len(run) - 64)
        for start in dict.fromkeys(starts):
            if start < 0 or start + 64 > len(run):
                continue
            enc_key_hex = run[start : start + 64]
            try:
                enc_key = bytes.fromhex(enc_key_hex)
            except ValueError:
                continue
            if not _probable_key(enc_key):
                continue
            salt = run[start + 64 : start + 96] if start + 96 <= len(run) else None
            item = (enc_key_hex, salt)
            if item not in seen:
                seen.add(item)
                out.append(item)
    return out


def _accept_candidate(
    enc_key_hex: str,
    embedded_salt: str | None,
    db_files: list,
    key_map: dict[str, str],
    remaining_salts: set[str],
) -> int:
    try:
        enc_key = bytes.fromhex(enc_key_hex)
    except ValueError:
        return 0
    if not _probable_key(enc_key):
        return 0
    matched = 0
    targets = [embedded_salt] if embedded_salt in remaining_salts else list(remaining_salts)
    for salt_hex in targets:
        if salt_hex not in remaining_salts:
            continue
        for _rel, _path, _sz, s, page1 in db_files:
            if s == salt_hex and verify_key_for_db(enc_key, page1):
                key_map[salt_hex] = enc_key_hex
                remaining_salts.discard(salt_hex)
                matched += 1
                break
    return matched


def scan_config_cipher(
    handle,
    regions: list[tuple[int, int]],
    db_files: list,
    key_map: dict[str, str],
    remaining_salts: set[str],
    log: Callable[[str], None],
    pid: int,
) -> int:
    """微信 4.1+ Config.Cipher 运行时扫描，返回新匹配 salt 数。"""
    needles = _find_needle(regions, handle, CONFIG_CIPHER_NAME)
    if not needles:
        log(f"  [4.1] PID={pid} 未找到 Config.Cipher 字符串")
        return 0

    patterns = [
        struct.pack("<Q", addr) + struct.pack("<Q", len(CONFIG_CIPHER_NAME))
        for addr in needles
    ]
    before = len(key_map)
    seen_cand: set[tuple[str, str | None]] = set()
    nodes = 0
    cands = 0

    for base, data in _iter_chunks(regions, handle, overlap=0x80):
        if not remaining_salts:
            break
        for pattern in patterns:
            pos = data.find(pattern)
            while pos >= 0:
                qaddr = base + pos
                node = read_mem(handle, qaddr - 0x10, 0x50)
                if not node or len(node) < 0x40:
                    pos = data.find(pattern, pos + 1)
                    continue
                if _u64(node, 0x10) not in needles or _u64(node, 0x18) != len(CONFIG_CIPHER_NAME):
                    pos = data.find(pattern, pos + 1)
                    continue
                config_ptr = _u64(node, 0x28)
                if not (0x10000 <= config_ptr < MAX_USER_ADDRESS):
                    pos = data.find(pattern, pos + 1)
                    continue
                nodes += 1
                obj = read_mem(handle, config_ptr + 0x88, 0x28)
                if not obj or len(obj) < 0x18:
                    pos = data.find(pattern, pos + 1)
                    continue
                data_ptr = _u64(obj, 0x8)
                data_len = _u64(obj, 0x10)
                if not (0 < data_len <= CONFIG_BLOB_MAX and 0x10000 <= data_ptr < MAX_USER_ADDRESS):
                    pos = data.find(pattern, pos + 1)
                    continue
                blob = read_mem(handle, data_ptr, int(data_len))
                if not blob or len(blob) != data_len:
                    pos = data.find(pattern, pos + 1)
                    continue
                for enc_key_hex, embedded_salt in _config_key_candidates(blob):
                    item = (enc_key_hex, embedded_salt)
                    if item in seen_cand:
                        continue
                    seen_cand.add(item)
                    cands += 1
                    _accept_candidate(
                        enc_key_hex, embedded_salt, db_files, key_map, remaining_salts
                    )
                pos = data.find(pattern, pos + 1)

    gained = len(key_map) - before
    if gained:
        log(f"  [4.1] PID={pid} 匹配 {gained} 个库 (nodes={nodes}, candidates={cands})")
    else:
        log(f"  [4.1] PID={pid} 无有效密钥 (nodes={nodes}, candidates={cands})")
    return gained


def scan_legacy_raw_keys(
    handle,
    regions: list[tuple[int, int]],
    db_files: list,
    key_map: dict[str, str],
    remaining_salts: set[str],
) -> int:
    """微信 4.0.x 明文 raw key 扫描。"""
    before = len(key_map)
    for base, size in regions:
        if not remaining_salts:
            break
        data = read_mem(handle, base, size)
        if not data:
            continue
        for m in HEX_RE.finditer(data):
            hs = m.group(1).decode("ascii").lower()
            if len(hs) < 96:
                # 仅 enc_key，对所有剩余 salt 试
                if len(hs) == 64:
                    _accept_candidate(hs, None, db_files, key_map, remaining_salts)
                continue
            enc_key_hex = hs[:64]
            salt_hex = hs[64:96]
            _accept_candidate(enc_key_hex, salt_hex, db_files, key_map, remaining_salts)
            if len(hs) > 96 and len(hs) % 2 == 0:
                _accept_candidate(hs[:64], hs[-32:], db_files, key_map, remaining_salts)
    return len(key_map) - before


def cross_verify(db_files: list, key_map: dict[str, str], remaining_salts: set[str]) -> None:
    known = list(dict.fromkeys(key_map.values()))
    for salt_hex in list(remaining_salts):
        page1 = next((p for *_r, s, p in db_files if s == salt_hex), None)
        if page1 is None:
            continue
        for enc_hex in known:
            if verify_key_for_db(bytes.fromhex(enc_hex), page1):
                key_map[salt_hex] = enc_hex
                remaining_salts.discard(salt_hex)
                break


def extract_keys(
    db_dir: Path,
    out_file: Path,
    log: Callable[[str], None] | None = None,
) -> dict:
    """提取密钥并写入 all_keys.json。"""
    _log = log or (lambda s: print(s, flush=True))
    db_dir = Path(db_dir)
    if not db_dir.is_dir():
        raise FileNotFoundError(f"数据库目录不存在: {db_dir}")

    db_files, salt_to_dbs = collect_db_files(db_dir)
    _log(f"找到 {len(db_files)} 个数据库, {len(salt_to_dbs)} 个不同 salt")
    if not db_files:
        raise RuntimeError("未找到可用的 .db 文件")

    pids = get_weixin_pids()
    if not pids:
        raise RuntimeError("未找到 Weixin.exe，请先登录并保持微信运行")

    key_map: dict[str, str] = {}
    remaining_salts = set(salt_to_dbs.keys())
    t0 = time.time()

    # 1) 微信 4.1+ Config.Cipher
    for pid in pids:
        handle = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
        if not handle:
            _log(f"[!] 无法打开 PID={pid}（需要管理员权限）")
            continue
        try:
            regions = enum_regions(handle)
            total_mb = sum(s for _, s in regions) / 1024 / 1024
            _log(f"[*] 扫描 PID={pid} ({total_mb:.0f}MB, {len(regions)} 区域)")
            scan_config_cipher(handle, regions, db_files, key_map, remaining_salts, _log, pid)
        finally:
            kernel32.CloseHandle(handle)
        if not remaining_salts:
            break

    # 2) 回退：4.0 明文 raw key
    if remaining_salts:
        _log("[*] 尝试 4.0 明文 raw key 扫描...")
        for pid in pids:
            handle = kernel32.OpenProcess(
                PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid
            )
            if not handle:
                continue
            try:
                regions = enum_regions(handle)
                n = scan_legacy_raw_keys(handle, regions, db_files, key_map, remaining_salts)
                if n:
                    _log(f"  [4.0] PID={pid} 新匹配 {n}")
            finally:
                kernel32.CloseHandle(handle)
            if not remaining_salts:
                break

    cross_verify(db_files, key_map, remaining_salts)
    elapsed = time.time() - t0
    _log(f"扫描完成: {elapsed:.1f}s, 匹配 {len(key_map)}/{len(salt_to_dbs)}")

    result: dict[str, dict] = {"_db_dir": str(db_dir)}
    for rel, _abs, size, salt_hex, _page1 in db_files:
        enc = key_map.get(salt_hex)
        if not enc:
            _log(f"  MISSING: {rel}")
            continue
        result[rel] = {
            "enc_key": enc,
            "salt": salt_hex,
            "size_mb": round(size / 1024 / 1024, 1),
        }

    out_file = Path(out_file)
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    _log(f"密钥已保存: {out_file} ({len(result) - 1} 个库)")
    if len(result) <= 1:
        raise RuntimeError(
            "未能提取到密钥。请确认：1) 管理员运行 2) 微信已登录 "
            "3) 版本为 PC 微信 4.x（Weixin.exe）"
        )
    return result
