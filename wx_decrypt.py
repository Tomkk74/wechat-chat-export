"""微信 4.x SQLCipher 4 数据库解密。"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Callable

from Crypto.Cipher import AES

from wx_keys import PAGE_SZ, RESERVE_SZ, SALT_SZ, verify_key_for_db

SQLITE_HDR = b"SQLite format 3\x00"


def decrypt_page(enc_key: bytes, page_data: bytes, pgno: int) -> bytes:
    iv = page_data[PAGE_SZ - RESERVE_SZ : PAGE_SZ - 64]
    if pgno == 1:
        encrypted = page_data[SALT_SZ : PAGE_SZ - RESERVE_SZ]
        plain = AES.new(enc_key, AES.MODE_CBC, iv).decrypt(encrypted)
        return SQLITE_HDR + plain + (b"\x00" * RESERVE_SZ)
    encrypted = page_data[: PAGE_SZ - RESERVE_SZ]
    plain = AES.new(enc_key, AES.MODE_CBC, iv).decrypt(encrypted)
    return plain + (b"\x00" * RESERVE_SZ)


def decrypt_database(db_path: Path, out_path: Path, enc_key_hex: str) -> bool:
    enc_key = bytes.fromhex(enc_key_hex)
    size = db_path.stat().st_size
    if size < PAGE_SZ:
        return False
    total_pages = (size + PAGE_SZ - 1) // PAGE_SZ

    with open(db_path, "rb") as f:
        page1 = f.read(PAGE_SZ)
        if not verify_key_for_db(enc_key, page1):
            return False
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with open(out_path, "wb") as out:
            out.write(decrypt_page(enc_key, page1, 1))
            for pgno in range(2, total_pages + 1):
                page = f.read(PAGE_SZ)
                if len(page) < PAGE_SZ:
                    page = page + b"\x00" * (PAGE_SZ - len(page))
                out.write(decrypt_page(enc_key, page, pgno))
    return True


def _rel_to_path(base: Path, rel: str) -> Path:
    return base.joinpath(*rel.replace("\\", "/").split("/"))


def decrypt_all(
    db_dir: Path,
    keys_file: Path,
    out_dir: Path,
    log: Callable[[str], None] | None = None,
    only: set[str] | None = None,
) -> int:
    """按 all_keys.json 解密数据库，返回成功数量。"""
    _log = log or print
    keys = json.loads(Path(keys_file).read_text(encoding="utf-8"))
    db_dir = Path(db_dir)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    only_norm = None
    if only:
        only_norm = {x.replace("\\", "/") for x in only}

    ok = 0
    fail = 0
    items = sorted(
        ((k, v) for k, v in keys.items() if isinstance(v, dict) and "enc_key" in v),
        key=lambda kv: kv[1].get("size_mb", 0),
    )
    for rel, info in items:
        rel_norm = rel.replace("\\", "/")
        if only_norm and rel_norm not in only_norm:
            continue
        src = _rel_to_path(db_dir, rel)
        dst = _rel_to_path(out_dir, rel)
        if not src.exists():
            _log(f"SKIP 缺失: {rel}")
            fail += 1
            continue
        _log(f"解密 {rel} ({info.get('size_mb')} MB) ...")
        try:
            if decrypt_database(src, dst, info["enc_key"]):
                try:
                    con = sqlite3.connect(str(dst))
                    tables = con.execute(
                        "SELECT name FROM sqlite_master WHERE type='table' LIMIT 5"
                    ).fetchall()
                    con.close()
                    _log(f"  OK ({len(tables)}+ tables)")
                    ok += 1
                except sqlite3.Error as e:
                    _log(f"  WARN 打开失败: {e}")
                    fail += 1
            else:
                _log("  FAIL HMAC 校验失败")
                fail += 1
        except Exception as e:
            _log(f"  FAIL {e}")
            fail += 1
    _log(f"解密完成: 成功 {ok}, 失败 {fail}")
    return ok
