#!/usr/bin/env python3
"""
Hacker-Themed Professional Login (single file)
- Tkinter GUI with dark "hacker" theme and animated cursor ripple
- Local credentials stored in users.json (passwords hashed with PBKDF2-HMAC-SHA256)
- Features: Signup, Login, Show/Hide password, Remember username checkbox (local)
- Simple lockout on repeated failed attempts
- Single file — run: python hacker_login.py
"""

import json
import os
import sys
import hashlib
import secrets
import time
import threading
try:
    import tkinter as tk
    from tkinter import ttk, messagebox
except Exception as e:
    print("Tkinter required. On Ubuntu: sudo apt install python3-tk")
    raise

# ---------- Config ----------
APP_TITLE = "Access Portal"
DATA_FILE = "users.json"
REMEMBER_FILE = "remember.json"
WIDTH = 620
HEIGHT = 420

# Theme colors (hacker-ish)
BG = "#0b0f14"
PANEL = "#071018"
GLASS = "#0d1720"
ACCENT = "#00ff99"      # neon green
ACCENT2 = "#39ff14"
TEXT = "#c7f9e8"
MUTED = "#6f8b82"
ERROR = "#ff6b6b"

# Security params
PBKDF2_ITER = 120_000
SALT_BYTES = 16
LOCKOUT_THRESHOLD = 5
LOCKOUT_SECONDS = 30

# ---------- Utilities ----------
def load_users(path=DATA_FILE):
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}

def save_users(users, path=DATA_FILE):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(users, f, indent=2)

def hash_password(password, salt=None):
    if salt is None:
        salt = secrets.token_bytes(SALT_BYTES)
    if isinstance(salt, str):
        salt = bytes.fromhex(salt)
    pwd = password.encode("utf-8")
    dk = hashlib.pbkdf2_hmac("sha256", pwd, salt, PBKDF2_ITER)
    return {"salt": salt.hex(), "hash": dk.hex(), "iter": PBKDF2_ITER}

def verify_password(password, record):
    try:
        salt = record["salt"]
        expected = record["hash"]
        iter_count = record.get("iter", PBKDF2_ITER)
        pwd = password.encode("utf-8")
        dk = hashlib.pbkdf2_hmac("sha256", pwd, bytes.fromhex(salt), iter_count)
        return dk.hex() == expected
    except Exception:
        return False

def load_remember():
    if not os.path.exists(REMEMBER_FILE):
        return {}
    try:
        with open(REMEMBER_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}

def save_remember(data):
    with open(REMEMBER_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

# ---------- App ----------
class HackerLoginApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(APP_TITLE)
        self.geometry(f"{WIDTH}x{HEIGHT}")
        self.minsize(560, 360)
        self.configure(bg=BG)

        self.users = load_users()
        self.failed_attempts = {}
        self.locked_until = {}

        self._build_ui()
        self._load_remembered()
        # animated background thread
        self._running = True
        threading.Thread(target=self._bg_glow_loop, daemon=True).start()

    def _build_ui(self):
        # top header with neon title
        header = tk.Frame(self, bg=BG, height=90)
        header.pack(fill="x", side="top")
        header.pack_propagate(False)
        title = tk.Label(header, text="ACCESS", fg=ACCENT, bg=BG,
                         font=("Consolas", 36, "bold"))
        title.place(relx=0.5, rely=0.35, anchor="center")
        subtitle = tk.Label(header, text="Secure Gateway", fg=MUTED, bg=BG,
                            font=("Consolas", 10))
        subtitle.place(relx=0.5, rely=0.72, anchor="center")

        # main panel
        panel = tk.Frame(self, bg=PANEL, bd=0, relief="flat")
        panel.pack(padx=28, pady=6, fill="both", expand=True)

        # left visual (terminal-like)
        left = tk.Frame(panel, bg=GLASS, width=260)
        left.pack(side="left", fill="y")
        left.pack_propagate(False)
        # faux terminal text
        tlabel = tk.Label(left, text=self._terminal_text(), justify="left",
                          fg=ACCENT, bg=GLASS, font=("Courier New", 9))
        tlabel.pack(padx=12, pady=12, anchor="nw")
        # animated cursor
        self.cursor_label = tk.Label(left, text="_", fg=ACCENT2, bg=GLASS, font=("Courier New", 12, "bold"))
        self.cursor_label.place(x=16, y=80)

        # right form
        right = tk.Frame(panel, bg=PANEL)
        right.pack(side="right", fill="both", expand=True, padx=14, pady=12)

        # Username
        lbl_user = tk.Label(right, text="Username", fg=TEXT, bg=PANEL, font=("Consolas", 10))
        lbl_user.pack(anchor="w", pady=(6,0))
        self.var_user = tk.StringVar()
        ent_user = tk.Entry(right, textvariable=self.var_user, bg=BG, fg=TEXT,
                            insertbackground=TEXT, relief="flat", font=("Consolas", 11))
        ent_user.pack(fill="x", pady=(2,6), ipady=8)

        # Password
        lbl_pwd = tk.Label(right, text="Password", fg=TEXT, bg=PANEL, font=("Consolas", 10))
        lbl_pwd.pack(anchor="w", pady=(6,0))
        self.var_pwd = tk.StringVar()
        self.ent_pwd = tk.Entry(right, textvariable=self.var_pwd, bg=BG, fg=TEXT,
                                insertbackground=TEXT, relief="flat", font=("Consolas", 11), show="•")
        self.ent_pwd.pack(fill="x", pady=(2,6), ipady=8)

        # Show checkbox + remember
        cb_frame = tk.Frame(right, bg=PANEL)
        cb_frame.pack(fill="x", pady=(0,6))
        self.show_var = tk.BooleanVar(value=False)
        cb_show = tk.Checkbutton(cb_frame, text="Show", variable=self.show_var, command=self._toggle_show,
                                 bg=PANEL, fg=MUTED, selectcolor=BG, activebackground=PANEL)
        cb_show.pack(side="left")
        self.rem_var = tk.BooleanVar(value=False)
        cb_rem = tk.Checkbutton(cb_frame, text="Remember username", variable=self.rem_var,
                                bg=PANEL, fg=MUTED, selectcolor=BG, activebackground=PANEL)
        cb_rem.pack(side="right")

        # Status line
        self.status_var = tk.StringVar(value="")
        status_lbl = tk.Label(right, textvariable=self.status_var, fg=ACCENT2, bg=PANEL, font=("Consolas",9))
        status_lbl.pack(anchor="w", pady=(4,8))

        # Buttons row
        btn_row = tk.Frame(right, bg=PANEL)
        btn_row.pack(fill="x", pady=(6,0))
        btn_login = tk.Button(btn_row, text="LOGIN", command=self.try_login, bg=ACCENT, fg="#021006",
                              relief="flat", font=("Consolas", 10, "bold"))
        btn_login.pack(side="left", padx=(0,8), ipadx=10, ipady=6)
        btn_signup = tk.Button(btn_row, text="SIGN UP", command=self.open_signup, bg=BG, fg=TEXT,
                               relief="flat", font=("Consolas", 10))
        btn_signup.pack(side="left", ipadx=8, ipady=6)
        btn_exit = tk.Button(btn_row, text="EXIT", command=self._quit, bg=GLASS, fg=MUTED,
                             relief="flat", font=("Consolas", 10))
        btn_exit.pack(side="right", ipadx=8, ipady=6)

        # footer small
        footer = tk.Label(self, text="Terminal v1.0 • Secure local auth", fg=MUTED, bg=BG, font=("Consolas",8))
        footer.pack(side="bottom", pady=(0,8))

        # keyboard bindings
        self.bind("<Return>", lambda e: self.try_login())

    def _terminal_text(self):
        lines = [
            "root@localhost:~$ last login: 2m ago",
            "scanning ports... [OK]",
            "init secure module... [OK]",
            "handshaking... [OK]",
            ""
        ]
        return "\n".join(lines)

    def _bg_glow_loop(self):
        # subtle cursor blink + status refresh
        on = True
        while self._running:
            try:
                self.cursor_label.config(fg=ACCENT2 if on else GLASS)
            except Exception:
                pass
            on = not on
            time.sleep(0.6)

    def _toggle_show(self):
        if self.show_var.get():
            self.ent_pwd.config(show="")
        else:
            self.ent_pwd.config(show="•")

    def _load_remembered(self):
        data = load_remember()
        name = data.get("username")
        rem = data.get("remember", False)
        if name:
            self.var_user.set(name)
            self.rem_var.set(rem)

    def _save_remembered(self):
        if self.rem_var.get():
            save_remember({"username": self.var_user.get(), "remember": True})
        else:
            try:
                if os.path.exists(REMEMBER_FILE):
                    os.remove(REMEMBER_FILE)
            except Exception:
                pass

    def try_login(self):
        username = (self.var_user.get() or "").strip()
        password = self.var_pwd.get() or ""
        if not username or not password:
            self._set_status("Enter username and password", error=True)
            return

        # lockout check
        now = time.time()
        if username in self.locked_until and now < self.locked_until[username]:
            remaining = int(self.locked_until[username] - now)
            self._set_status(f"Account locked. Try again in {remaining}s", error=True)
            return

        user = self.users.get(username)
        if user and verify_password(password, user.get("pwd")):
            self.failed_attempts[username] = 0
            self._save_remembered()
            self._on_success(username)
        else:
            cnt = self.failed_attempts.get(username, 0) + 1
            self.failed_attempts[username] = cnt
            if cnt >= LOCKOUT_THRESHOLD:
                self.locked_until[username] = time.time() + LOCKOUT_SECONDS
                self._set_status(f"Too many attempts — locked {LOCKOUT_SECONDS}s", error=True)
            else:
                self._set_status("Invalid credentials", error=True)

    def _on_success(self, username):
        self._set_status("Access granted", error=False)
        # show a secure-looking success screen
        top = tk.Toplevel(self)
        top.title("Console")
        top.geometry("680x420")
        top.configure(bg=BG)
        lbl = tk.Label(top, text=f"Welcome {username}\n\n> SESSION STARTED", fg=ACCENT, bg=BG,
                       font=("Consolas", 13))
        lbl.pack(padx=24, pady=24)
        btn_close = tk.Button(top, text="Close Session", command=top.destroy, bg=GLASS, fg=MUTED, relief="flat")
        btn_close.pack(pady=12)
        # optional: write to a session log
        try:
            with open("session.log", "a", encoding="utf-8") as f:
                f.write(f"{time.ctime()}: {username} logged in\n")
        except Exception:
            pass

    def _set_status(self, text, error=False):
        self.status_var.set(text)
        if error:
            self.status_var_label_color(ERROR := ERROR)  # no-op for clarity
        # small visual flash
        def flash():
            orig = self.status_var.get()
            # we already set text; flash accent then revert to muted after 2s
            # color change via configure of widget: find it
            for w in self.winfo_children():
                pass
            # simpler: just schedule clear of status
            time.sleep(2)
            if self.status_var.get() == text:
                self.status_var.set("")
        threading.Thread(target=flash, daemon=True).start()

    def open_signup(self):
        SignupDialog(self, self.users, on_create=self._on_new_user)

    def _on_new_user(self, username):
        # save users immediately
        save_users(self.users)
        self._set_status(f"User '{username}' created")

    def _quit(self):
        self._running = False
        self.destroy()

# ---------- Signup Dialog ----------
class SignupDialog(tk.Toplevel):
    def __init__(self, parent, users, on_create=None):
        super().__init__(parent)
        self.title("Create Account")
        self.geometry("420x320")
        self.configure(bg=BG)
        self.users = users
        self.on_create = on_create

        lbl = tk.Label(self, text="Create Account", fg=ACCENT, bg=BG, font=("Consolas", 14, "bold"))
        lbl.pack(pady=(12,6))

        frm = tk.Frame(self, bg=PANEL)
        frm.pack(padx=12, pady=8, fill="both", expand=True)

        tk.Label(frm, text="Username", fg=TEXT, bg=PANEL, font=("Consolas",10)).pack(anchor="w", pady=(6,0))
        self.var_user = tk.StringVar()
        tk.Entry(frm, textvariable=self.var_user, bg=GLASS, fg=TEXT, insertbackground=TEXT, relief="flat").pack(fill="x", ipady=6, pady=(2,6))

        tk.Label(frm, text="Password", fg=TEXT, bg=PANEL, font=("Consolas",10)).pack(anchor="w", pady=(6,0))
        self.var_pwd = tk.StringVar()
        tk.Entry(frm, textvariable=self.var_pwd, bg=GLASS, fg=TEXT, insertbackground=TEXT, relief="flat", show="•").pack(fill="x", ipady=6, pady=(2,6))

        tk.Label(frm, text="Confirm Password", fg=TEXT, bg=PANEL, font=("Consolas",10)).pack(anchor="w", pady=(6,0))
        self.var_pwd2 = tk.StringVar()
        tk.Entry(frm, textvariable=self.var_pwd2, bg=GLASS, fg=TEXT, insertbackground=TEXT, relief="flat", show="•").pack(fill="x", ipady=6, pady=(2,6))

        self.msg = tk.Label(frm, text="", fg=ERROR, bg=PANEL, font=("Consolas",9))
        self.msg.pack(pady=(6,0))

        btn = tk.Button(self, text="Create", command=self.create_account, bg=ACCENT, fg="#021006", relief="flat")
        btn.pack(pady=(8,12), ipadx=8, ipady=6)

    def create_account(self):
        u = (self.var_user.get() or "").strip()
        p = self.var_pwd.get() or ""
        p2 = self.var_pwd2.get() or ""
        if not u or not p:
            self.msg.config(text="Enter username and password")
            return
        if p != p2:
            self.msg.config(text="Passwords do not match")
            return
        if u in self.users:
            self.msg.config(text="Username already exists")
            return
        rec = hash_password(p)
        self.users[u] = {"pwd": rec, "created": time.time()}
        save_users(self.users)
        if callable(self.on_create):
            self.on_create(u)
        messagebox.showinfo("Account", f"User '{u}' created.")
        self.destroy()

# ---------- Start ----------
if __name__ == "__main__":
    app = HackerLoginApp()
    app.mainloop()
