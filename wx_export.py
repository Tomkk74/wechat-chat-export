"""联系人列表与聊天记录 TXT 导出。"""

from __future__ import annotations

import hashlib
import re
import sqlite3
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Callable

try:
    import zstandard as zstd
except ImportError:
    zstd = None

MSG_TYPE = {
    1: "文本",
    3: "图片",
    34: "语音",
    42: "名片",
    43: "视频",
    47: "表情",
    48: "位置",
    49: "链接/文件/应用",
    50: "通话",
    10000: "系统",
    10002: "系统",
}


@dataclass
class Contact:
    username: str
    display: str
    remark: str
    nick: str
    is_group: bool
    msg_count: int = 0


def find_account_dirs(base: Path | None = None) -> list[Path]:
    """查找本机微信账号数据目录（含 db_storage）。"""
    candidates: list[Path] = []
    roots = []
    if base:
        roots.append(Path(base))
    else:
        home = Path.home()
        roots.extend(
            [
                home / "Documents" / "xwechat_files",
                home / "Documents" / "WeChat Files",
                Path("D:/") / "xwechat_files",
            ]
        )
    for root in roots:
        if not root.is_dir():
            continue
        for child in root.iterdir():
            if not child.is_dir():
                continue
            if (child / "db_storage").is_dir():
                candidates.append(child)
            elif child.name.startswith("wxid_") and (child / "Msg").is_dir():
                candidates.append(child)
    return candidates


def username_to_table(username: str) -> str:
    return "Msg_" + hashlib.md5(username.encode("utf-8")).hexdigest()


def _safe_text(value) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        if zstd is not None:
            try:
                return zstd.ZstdDecompressor().decompress(value).decode("utf-8", "replace")
            except Exception:
                pass
        return value.decode("utf-8", "replace")
    return str(value)


def _maybe_decompress(content, compress_flag) -> str:
    text = content
    if isinstance(content, bytes):
        if compress_flag == 4 and zstd is not None:
            try:
                text = zstd.ZstdDecompressor().decompress(content)
            except Exception:
                pass
        return _safe_text(text)
    return _safe_text(text)


def _strip_xml_noise(text: str) -> str:
    text = text.strip()
    if not text.startswith("<"):
        return text
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return text
    # 常见应用消息：取 title / des / url
    title = root.findtext(".//title") or root.findtext(".//Title") or ""
    des = root.findtext(".//des") or root.findtext(".//desc") or ""
    url = root.findtext(".//url") or ""
    parts = [p for p in (title, des, url) if p]
    if parts:
        return " | ".join(parts)
    # 系统消息
    plain = "".join(root.itertext()).strip()
    return plain or text


def _parse_group_prefix(content: str) -> tuple[str, str]:
    if ":\n" in content:
        sender, body = content.split(":\n", 1)
        return sender, body
    m = re.match(r"^([A-Za-z0-9_\-@.]+):(<\?xml|<msg|<msglist|<voipmsg|<sysmsg)", content)
    if m:
        sender = m.group(1)
        return sender, content[len(sender) + 1 :]
    return "", content


def load_contacts(decrypted_dir: Path) -> dict[str, Contact]:
    contact_db = decrypted_dir / "contact" / "contact.db"
    contacts: dict[str, Contact] = {}
    if not contact_db.exists():
        return contacts
    con = sqlite3.connect(str(contact_db))
    con.row_factory = sqlite3.Row
    cols = {r["name"] for r in con.execute("PRAGMA table_info(contact)")}
    fields = [c for c in ("username", "remark", "nick_name", "alias", "type") if c in cols]
    if "username" not in fields:
        con.close()
        return contacts
    for row in con.execute(f"SELECT {','.join(fields)} FROM contact"):
        username = row["username"] or ""
        if not username or username in ("filehelper",):
            pass
        remark = row["remark"] if "remark" in fields else ""
        nick = row["nick_name"] if "nick_name" in fields else ""
        remark = remark or ""
        nick = nick or ""
        display = remark or nick or username
        contacts[username] = Contact(
            username=username,
            display=display,
            remark=remark,
            nick=nick,
            is_group=username.endswith("@chatroom"),
        )
    con.close()
    return contacts


def load_sessions(decrypted_dir: Path) -> list[tuple[str, str, int]]:
    """返回 [(username, summary, last_timestamp), ...]"""
    session_db = decrypted_dir / "session" / "session.db"
    if not session_db.exists():
        return []
    con = sqlite3.connect(str(session_db))
    con.row_factory = sqlite3.Row
    tables = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")]
    target = None
    for name in tables:
        if name.lower() in ("sessiontable", "session", "sessions"):
            target = name
            break
    if not target:
        # 取第一个像会话的表
        for name in tables:
            cols = {r[1] for r in con.execute(f"PRAGMA table_info([{name}])")}
            if "username" in cols or "user_name" in cols:
                target = name
                break
    if not target:
        con.close()
        return []

    cols = {r[1] for r in con.execute(f"PRAGMA table_info([{target}])")}
    user_col = "username" if "username" in cols else ("user_name" if "user_name" in cols else None)
    if not user_col:
        con.close()
        return []
    summary_col = next((c for c in ("summary", "content", "last_msg", "msg") if c in cols), None)
    time_col = next(
        (c for c in ("last_timestamp", "sort_timestamp", "timestamp", "create_time") if c in cols),
        None,
    )
    select = [user_col]
    if summary_col:
        select.append(summary_col)
    if time_col:
        select.append(time_col)
    order = f" ORDER BY {time_col} DESC" if time_col else ""
    rows = con.execute(f"SELECT {', '.join(select)} FROM [{target}]{order}").fetchall()
    con.close()
    result = []
    for row in rows:
        username = row[0] or ""
        if not username:
            continue
        summary = row[1] if summary_col else ""
        ts = int(row[2] or 0) if time_col and len(row) > 2 else 0
        result.append((username, str(summary or ""), ts))
    return result


def list_chat_contacts(decrypted_dir: Path) -> list[Contact]:
    """列出有聊天记录的联系人/群（优先会话列表，并统计消息条数）。"""
    contacts = load_contacts(decrypted_dir)
    sessions = load_sessions(decrypted_dir)
    username_to_count: dict[str, int] = {}

    # 统计各 Msg_ 表行数，并反查 username
    md5_to_user = {hashlib.md5(u.encode()).hexdigest(): u for u in contacts}
    msg_dir = decrypted_dir / "message"
    if msg_dir.is_dir():
        for db_path in sorted(msg_dir.glob("message_*.db")):
            if db_path.name.endswith(("-wal", "-shm")):
                continue
            con = sqlite3.connect(str(db_path))
            try:
                tables = con.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'Msg_%'"
                ).fetchall()
                # Name2Id 补充未知用户
                try:
                    for rowid, user_name in con.execute("SELECT rowid, user_name FROM Name2Id"):
                        if user_name and user_name not in contacts:
                            contacts[user_name] = Contact(
                                username=user_name,
                                display=user_name,
                                remark="",
                                nick="",
                                is_group=user_name.endswith("@chatroom"),
                            )
                            md5_to_user[hashlib.md5(user_name.encode()).hexdigest()] = user_name
                except sqlite3.Error:
                    pass
                for (tname,) in tables:
                    digest = tname[4:]
                    username = md5_to_user.get(digest)
                    if not username:
                        try:
                            for (uname,) in con.execute("SELECT user_name FROM Name2Id"):
                                if uname and hashlib.md5(uname.encode()).hexdigest() == digest:
                                    username = uname
                                    if uname not in contacts:
                                        contacts[uname] = Contact(
                                            username=uname,
                                            display=uname,
                                            remark="",
                                            nick="",
                                            is_group=uname.endswith("@chatroom"),
                                        )
                                    break
                        except sqlite3.Error:
                            pass
                    if not username:
                        continue
                    try:
                        cnt = con.execute(f"SELECT COUNT(*) FROM [{tname}]").fetchone()[0]
                    except sqlite3.Error:
                        cnt = 0
                    username_to_count[username] = username_to_count.get(username, 0) + int(cnt)
            finally:
                con.close()

    ordered: list[Contact] = []
    seen = set()
    for username, _summary, _ts in sessions:
        if username in seen:
            continue
        seen.add(username)
        c = contacts.get(username) or Contact(
            username=username,
            display=username,
            remark="",
            nick="",
            is_group=username.endswith("@chatroom"),
        )
        c.msg_count = username_to_count.get(username, 0)
        ordered.append(c)

    for username, cnt in sorted(username_to_count.items(), key=lambda x: -x[1]):
        if username in seen:
            for c in ordered:
                if c.username == username:
                    c.msg_count = cnt
                    break
            continue
        seen.add(username)
        c = contacts.get(username) or Contact(
            username=username,
            display=username,
            remark="",
            nick="",
            is_group=username.endswith("@chatroom"),
        )
        c.msg_count = cnt
        ordered.append(c)

    # 有消息的排前面
    ordered.sort(key=lambda c: (-c.msg_count, c.display.lower()))
    return ordered


def _load_name2id(con: sqlite3.Connection) -> dict[int, str]:
    mapping: dict[int, str] = {}
    try:
        for rowid, user_name in con.execute("SELECT rowid, user_name FROM Name2Id"):
            if user_name:
                mapping[int(rowid)] = user_name
    except sqlite3.Error:
        pass
    return mapping


def _display_of(username: str, contacts: dict[str, Contact], self_wxid: str) -> str:
    if self_wxid and username == self_wxid:
        return "我"
    c = contacts.get(username)
    if c:
        return c.display
    return username or "未知"


def detect_self_wxid(account_dir: Path, contacts: dict[str, Contact]) -> str:
    """从账号目录名推测自己的 wxid。"""
    name = account_dir.name
    # 形如 wxid_xxx_97b0
    m = re.match(r"(wxid_[a-z0-9]+)", name, re.I)
    if m:
        cand = m.group(1)
        # 有时目录带后缀，联系人表里是纯 wxid
        if cand in contacts:
            return cand
        for u in contacts:
            if u.startswith(cand):
                return u
        return cand
    return ""


def fetch_messages(
    decrypted_dir: Path,
    username: str,
    contacts: dict[str, Contact],
    self_wxid: str = "",
) -> list[dict]:
    table = username_to_table(username)
    is_group = username.endswith("@chatroom")
    chat_display = _display_of(username, contacts, self_wxid)
    rows: list[dict] = []
    msg_dir = decrypted_dir / "message"
    if not msg_dir.is_dir():
        return rows

    for db_path in sorted(msg_dir.glob("message_*.db")):
        con = sqlite3.connect(str(db_path))
        try:
            exists = con.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=? LIMIT 1",
                (table,),
            ).fetchone()
            if not exists:
                continue
            id_map = _load_name2id(con)
            cols = {r[1] for r in con.execute(f"PRAGMA table_info([{table}])")}
            has_ct = "WCDB_CT_message_content" in cols
            has_compress = "compress_content" in cols
            select = [
                "local_id",
                "local_type",
                "create_time",
                "real_sender_id",
                "message_content",
            ]
            if has_compress:
                select.append("compress_content")
            if has_ct:
                select.append("WCDB_CT_message_content")
            sql = (
                f"SELECT {', '.join(select)} FROM [{table}] "
                f"ORDER BY create_time ASC, local_id ASC"
            )
            for row in con.execute(sql):
                local_id = row[0]
                local_type = int(row[1] or 0) & 0xFFFF
                create_time = int(row[2] or 0)
                real_sender_id = int(row[3] or 0)
                raw_content = row[4]
                compress_content = row[5] if has_compress else None
                ct_flag = row[-1] if has_ct else None

                content = _maybe_decompress(raw_content, ct_flag)
                if not content and compress_content:
                    content = _maybe_decompress(compress_content, 4)

                sender_from_content = ""
                if is_group:
                    sender_from_content, content = _parse_group_prefix(content)

                sender_username = id_map.get(real_sender_id, "")
                if is_group:
                    if sender_username and sender_username != username:
                        sender_label = _display_of(sender_username, contacts, self_wxid)
                    elif sender_from_content:
                        sender_label = _display_of(sender_from_content, contacts, self_wxid)
                    else:
                        sender_label = "群成员"
                else:
                    if self_wxid and sender_username == self_wxid:
                        sender_label = "我"
                    elif sender_username == username:
                        sender_label = chat_display
                    elif sender_username:
                        sender_label = _display_of(sender_username, contacts, self_wxid)
                    else:
                        # 常见：自己发出的消息 real_sender 指向自己
                        sender_label = "我" if real_sender_id in (1, 2) and not sender_username else chat_display

                if local_type == 10000 or local_type == 10002:
                    sender_label = "系统"

                body = content
                if local_type == 1:
                    pass
                elif local_type in (3, 34, 43, 47, 42, 48, 50):
                    label = MSG_TYPE.get(local_type, f"类型{local_type}")
                    body = f"[{label}]"
                elif local_type == 49:
                    body = f"[应用消息] {_strip_xml_noise(content)}"
                else:
                    label = MSG_TYPE.get(local_type, f"类型{local_type}")
                    cleaned = _strip_xml_noise(content)
                    body = f"[{label}] {cleaned}" if cleaned else f"[{label}]"

                rows.append(
                    {
                        "local_id": local_id,
                        "time": datetime.fromtimestamp(create_time).strftime("%Y-%m-%d %H:%M:%S")
                        if create_time
                        else "",
                        "timestamp": create_time,
                        "sender": sender_label,
                        "type": local_type,
                        "content": body.replace("\r\n", "\n").strip(),
                    }
                )
        finally:
            con.close()

    rows.sort(key=lambda r: (r["timestamp"], r["local_id"]))
    return rows


def export_chat_txt(
    decrypted_dir: Path,
    username: str,
    out_path: Path,
    account_dir: Path | None = None,
    log: Callable[[str], None] | None = None,
) -> int:
    _log = log or print
    contacts = load_contacts(decrypted_dir)
    self_wxid = detect_self_wxid(account_dir, contacts) if account_dir else ""
    display = _display_of(username, contacts, self_wxid)
    messages = fetch_messages(decrypted_dir, username, contacts, self_wxid)
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    lines = [
        f"微信聊天记录导出",
        f"好友/群: {display}",
        f"微信ID: {username}",
        f"导出时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"消息条数: {len(messages)}",
        "=" * 60,
        "",
    ]
    for m in messages:
        content = m["content"]
        if "\n" in content:
            lines.append(f"[{m['time']}] {m['sender']}:")
            for part in content.split("\n"):
                lines.append(f"  {part}")
        else:
            lines.append(f"[{m['time']}] {m['sender']}: {content}")

    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    _log(f"已导出 {len(messages)} 条 -> {out_path}")
    return len(messages)


def sanitize_filename(name: str) -> str:
    name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name).strip(" .")
    return name[:80] or "chat"
