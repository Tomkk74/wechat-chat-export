"""
微信 PC（4.x / Weixin）聊天记录导出工具
- 从内存提取密钥 → 解密本地库 → 选择好友 → 导出 TXT
"""

from __future__ import annotations

import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from wx_decrypt import decrypt_all
from wx_export import (
    Contact,
    export_chat_txt,
    find_account_dirs,
    list_chat_contacts,
    sanitize_filename,
)
from wx_keys import extract_keys, is_admin


APP_DIR = Path(__file__).resolve().parent
DEFAULT_EXPORT = Path.home() / "Desktop" / "微信聊天记录导出"


class App(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("微信聊天记录导出工具")
        self.geometry("860x640")
        self.minsize(720, 520)

        self.account_var = tk.StringVar()
        self.db_dir_var = tk.StringVar()
        self.export_dir_var = tk.StringVar(value=str(DEFAULT_EXPORT))
        self.search_var = tk.StringVar()
        self.hide_empty_var = tk.BooleanVar(value=True)
        self.status_var = tk.StringVar(value="就绪")

        self.accounts: list[Path] = []
        self.contacts: list[Contact] = []
        self.filtered: list[Contact] = []
        self.decrypted_dir = APP_DIR / "decrypted"
        self.keys_file = APP_DIR / "all_keys.json"
        self._log_q: queue.Queue[str] = queue.Queue()
        self._busy = False

        self._build_ui()
        self._refresh_accounts()
        self.after(200, self._drain_log)
        if not is_admin():
            self.log("提示: 当前不是管理员。提取密钥需要「以管理员身份运行」。")

    def _build_ui(self) -> None:
        pad = {"padx": 10, "pady": 6}
        top = ttk.Frame(self)
        top.pack(fill="x", **pad)

        ttk.Label(top, text="微信账号目录:").grid(row=0, column=0, sticky="w")
        self.account_combo = ttk.Combobox(top, textvariable=self.account_var, state="readonly", width=70)
        self.account_combo.grid(row=0, column=1, sticky="ew", padx=6)
        self.account_combo.bind("<<ComboboxSelected>>", self._on_account_change)
        ttk.Button(top, text="刷新", command=self._refresh_accounts).grid(row=0, column=2)

        ttk.Label(top, text="db_storage:").grid(row=1, column=0, sticky="w")
        ttk.Entry(top, textvariable=self.db_dir_var).grid(row=1, column=1, sticky="ew", padx=6)
        ttk.Button(top, text="浏览", command=self._browse_db_dir).grid(row=1, column=2)

        ttk.Label(top, text="导出目录:").grid(row=2, column=0, sticky="w")
        ttk.Entry(top, textvariable=self.export_dir_var).grid(row=2, column=1, sticky="ew", padx=6)
        ttk.Button(top, text="浏览", command=self._browse_export_dir).grid(row=2, column=2)
        top.columnconfigure(1, weight=1)

        actions = ttk.Frame(self)
        actions.pack(fill="x", **pad)
        ttk.Button(actions, text="① 提取密钥并解密", command=self._start_decrypt).pack(side="left", padx=4)
        ttk.Button(actions, text="② 加载好友列表", command=self._start_load_contacts).pack(side="left", padx=4)
        ttk.Button(actions, text="③ 导出选中好友 TXT", command=self._start_export_selected).pack(side="left", padx=4)

        search = ttk.Frame(self)
        search.pack(fill="x", **pad)
        ttk.Label(search, text="搜索:").pack(side="left")
        ent = ttk.Entry(search, textvariable=self.search_var)
        ent.pack(side="left", fill="x", expand=True, padx=6)
        ent.bind("<KeyRelease>", lambda _e: self._apply_filter())
        ttk.Checkbutton(
            search,
            text="隐藏无消息",
            variable=self.hide_empty_var,
            command=self._apply_filter,
        ).pack(side="left", padx=4)

        mid = ttk.Panedwindow(self, orient="vertical")
        mid.pack(fill="both", expand=True, **pad)

        list_frame = ttk.Frame(mid)
        mid.add(list_frame, weight=3)
        cols = ("display", "username", "type", "count")
        self.tree = ttk.Treeview(list_frame, columns=cols, show="headings", selectmode="extended")
        self.tree.heading("display", text="备注/昵称")
        self.tree.heading("username", text="微信ID")
        self.tree.heading("type", text="类型")
        self.tree.heading("count", text="消息数")
        self.tree.column("display", width=220)
        self.tree.column("username", width=260)
        self.tree.column("type", width=80, anchor="center")
        self.tree.column("count", width=80, anchor="e")
        scroll = ttk.Scrollbar(list_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

        log_frame = ttk.Frame(mid)
        mid.add(log_frame, weight=2)
        ttk.Label(log_frame, text="运行日志").pack(anchor="w")
        self.log_text = tk.Text(log_frame, height=10, wrap="word")
        self.log_text.pack(fill="both", expand=True)
        self.log_text.configure(state="disabled")

        bottom = ttk.Frame(self)
        bottom.pack(fill="x", **pad)
        ttk.Label(bottom, textvariable=self.status_var).pack(side="left")
        ttk.Label(
            bottom,
            text="需管理员权限 · 微信需已登录运行 · 仅导出文本/类型标记",
        ).pack(side="right")

    def log(self, msg: str) -> None:
        self._log_q.put(msg)

    def _drain_log(self) -> None:
        try:
            while True:
                msg = self._log_q.get_nowait()
                self.log_text.configure(state="normal")
                self.log_text.insert("end", msg + "\n")
                self.log_text.see("end")
                self.log_text.configure(state="disabled")
        except queue.Empty:
            pass
        self.after(200, self._drain_log)

    def _set_busy(self, busy: bool, status: str = "") -> None:
        self._busy = busy
        if status:
            self.status_var.set(status)

    def _refresh_accounts(self) -> None:
        self.accounts = find_account_dirs()
        labels = [str(p) for p in self.accounts]
        self.account_combo["values"] = labels
        if labels:
            self.account_combo.current(0)
            self._on_account_change()
            self.log(f"发现 {len(labels)} 个账号目录")
        else:
            self.log("未自动找到账号目录，请手动浏览选择 db_storage 文件夹")

    def _on_account_change(self, _event=None) -> None:
        path = self.account_var.get().strip()
        if not path:
            return
        p = Path(path)
        db = p / "db_storage"
        if db.is_dir():
            self.db_dir_var.set(str(db))
        else:
            self.db_dir_var.set(str(p))

    def _browse_db_dir(self) -> None:
        d = filedialog.askdirectory(title="选择 db_storage 目录")
        if d:
            self.db_dir_var.set(d)

    def _browse_export_dir(self) -> None:
        d = filedialog.askdirectory(title="选择导出目录")
        if d:
            self.export_dir_var.set(d)

    def _run_bg(self, title: str, fn) -> None:
        if self._busy:
            messagebox.showinfo("提示", "已有任务在运行，请稍候")
            return

        def worker():
            self._set_busy(True, title)
            try:
                fn()
            except Exception as e:
                self.log(f"[错误] {e}")
                self.after(0, lambda: messagebox.showerror("错误", str(e)))
            finally:
                self._set_busy(False, "就绪")

        threading.Thread(target=worker, daemon=True).start()

    def _start_decrypt(self) -> None:
        def job():
            if not is_admin():
                raise RuntimeError("请右键「以管理员身份运行」本工具后再提取密钥")
            db_dir = Path(self.db_dir_var.get().strip())
            if not db_dir.is_dir():
                raise FileNotFoundError(f"数据库目录无效: {db_dir}")
            self.log("=" * 40)
            self.log("开始提取密钥（请保持微信已登录）...")
            extract_keys(db_dir, self.keys_file, log=self.log)
            self.log("开始解密数据库...")
            # 只解密导出需要的库
            needed = {
                "contact/contact.db",
                "session/session.db",
            }
            # message_*.db 都需要
            for p in (db_dir / "message").glob("message_*.db"):
                if not p.name.endswith(("-wal", "-shm")):
                    needed.add(f"message/{p.name}")
            n = decrypt_all(
                db_dir,
                self.keys_file,
                self.decrypted_dir,
                log=self.log,
                only=needed,
            )
            if n <= 0:
                raise RuntimeError("解密失败，请确认微信正在运行且以管理员运行本工具")
            self.log("解密完成，可点击「加载好友列表」")
            self.after(0, self._start_load_contacts)

        self._run_bg("正在解密...", job)

    def _start_load_contacts(self) -> None:
        def job():
            if not (self.decrypted_dir / "contact" / "contact.db").exists():
                raise FileNotFoundError("尚未解密成功，请先执行「提取密钥并解密」")
            self.log("加载好友/会话列表...")
            contacts = list_chat_contacts(self.decrypted_dir)
            self.contacts = contacts
            self.after(0, self._apply_filter)
            self.log(f"共 {len(contacts)} 个会话/联系人")

        self._run_bg("加载列表...", job)

    def _apply_filter(self) -> None:
        q = self.search_var.get().strip().lower()
        hide_empty = self.hide_empty_var.get()
        self.tree.delete(*self.tree.get_children())
        self.filtered = []
        for c in self.contacts:
            if hide_empty and c.msg_count <= 0:
                continue
            hay = f"{c.display} {c.username} {c.remark} {c.nick}".lower()
            if q and q not in hay:
                continue
            self.filtered.append(c)
            self.tree.insert(
                "",
                "end",
                iid=c.username,
                values=(
                    c.display,
                    c.username,
                    "群聊" if c.is_group else "好友",
                    c.msg_count,
                ),
            )
        self.status_var.set(f"列表 {len(self.filtered)}/{len(self.contacts)}")

    def _selected_contacts(self) -> list[Contact]:
        ids = self.tree.selection()
        by_user = {c.username: c for c in self.contacts}
        return [by_user[i] for i in ids if i in by_user]

    def _start_export_selected(self) -> None:
        selected = self._selected_contacts()
        if not selected:
            messagebox.showinfo("提示", "请先在列表中选择一个或多个好友/群")
            return

        def job():
            out_root = Path(self.export_dir_var.get().strip() or DEFAULT_EXPORT)
            account = Path(self.account_var.get().strip()) if self.account_var.get().strip() else None
            total = 0
            for c in selected:
                fname = sanitize_filename(f"{c.display}_{c.username}") + ".txt"
                out_path = out_root / fname
                self.log(f"导出: {c.display} ...")
                n = export_chat_txt(
                    self.decrypted_dir,
                    c.username,
                    out_path,
                    account_dir=account,
                    log=self.log,
                )
                total += n
            self.log(f"全部完成，共导出 {len(selected)} 个对象、{total} 条消息")
            self.log(f"保存位置: {out_root}")
            self.after(
                0,
                lambda: messagebox.showinfo(
                    "完成",
                    f"已导出 {len(selected)} 个聊天到:\n{out_root}",
                ),
            )

        self._run_bg("正在导出...", job)


def main() -> None:
    app = App()
    app.mainloop()


if __name__ == "__main__":
    main()
