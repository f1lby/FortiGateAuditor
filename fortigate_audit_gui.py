#!/usr/bin/env python3
"""
FortiGate Auditor - Windows desktop front end for fortigate_audit.py.

Run from source:   python fortigate_audit_gui.py [config files...]
Build the .exe:    see build_exe.ps1

Uses only the Python standard library (tkinter). The audit engine lives in
fortigate_audit.py, which must sit next to this file when running from source.
"""
from __future__ import annotations

import datetime
import os
import re
import sys
import tkinter as tk
import tkinter.font as tkfont
import webbrowser
from tkinter import filedialog, messagebox, ttk

import fortigate_audit as engine
import fortigate_reports as reports

APP_NAME = reports.TOOL_NAME
APP_VERSION = reports.TOOL_VERSION
APP_AUTHOR = reports.TOOL_AUTHOR
APP_URL = reports.TOOL_URL
APP_LICENCE = reports.TOOL_LICENCE
SPLASH_MS = 2000
# Window title bar text (plain text only: Windows title bars cannot hold links)
APP_TITLE = f"{APP_NAME} V{APP_VERSION}  |  Author: {APP_AUTHOR}  |  {APP_URL}  |  Licence: {APP_LICENCE}"
SEVERITIES = engine.SEVERITIES
SEV_SOLID = {"critical": "#b91c1c", "high": "#c2410c", "medium": "#a16207", "low": "#1d4ed8", "info": "#4b5563"}
SEV_TINT = {"critical": "#fde4e4", "high": "#ffedd5", "medium": "#fef6c7", "low": "#e3ecff", "info": "#f1f2f4"}
CHIP_OFF_BG, CHIP_OFF_FG = "#e5e7eb", "#9ca3af"
HEADER_BG = "#1f2937"
FOLDER_EXTENSIONS = (".conf", ".cfg")


def resource_path(name: str) -> str:
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, name)


def enable_dpi_awareness() -> None:
    if sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass


def device_name(path: str, meta: dict) -> str:
    return meta.get("hostname") or os.path.basename(path)


# --------------------------------------------------------------------------- splash screen

class Splash:
    """Borderless start-up window showing the name, version, author, repository and licence."""

    def __init__(self, root: tk.Tk):
        self.win = win = tk.Toplevel(root)
        win.title(f"{APP_NAME} - starting")
        win.overrideredirect(True)          # no title bar or borders
        win.attributes("-topmost", True)
        win.configure(bg=HEADER_BG)
        scale = root.winfo_fpixels("1i") / 96.0
        w, h = int(540 * scale), int(310 * scale)
        x = (win.winfo_screenwidth() - w) // 2
        y = (win.winfo_screenheight() - h) // 2
        win.geometry(f"{w}x{h}+{x}+{y}")
        try:
            win.iconbitmap(resource_path("fortiaudit.ico"))
        except tk.TclError:
            pass

        body = tk.Frame(win, bg=HEADER_BG, highlightthickness=1, highlightbackground="#4b5563")
        body.pack(fill="both", expand=True)
        s = lambda v: int(v * scale)  # noqa: E731

        # Shield logo (same design as the app icon)
        logo = tk.Canvas(body, width=s(84), height=s(96), bg=HEADER_BG, highlightthickness=0)
        logo.place(x=s(36), y=s(40))
        logo.create_polygon([s(v) for v in (42, 4, 80, 16, 80, 50, 42, 92, 4, 50, 4, 16)],
                            fill="#c8102e", outline="")
        logo.create_line(s(22), s(48), s(37), s(63), s(64), s(32), fill="white", width=s(9),
                         capstyle="round", joinstyle="round")

        tk.Label(body, text=APP_NAME, bg=HEADER_BG, fg="white",
                 font=("Segoe UI Semibold", 22)).place(x=s(140), y=s(40))
        tk.Label(body, text=f"V{APP_VERSION}", bg=HEADER_BG, fg="#cbd5e1",
                 font=("Segoe UI", 12)).place(x=s(142), y=s(86))
        tk.Label(body, text="FortiGate configuration security checks", bg=HEADER_BG, fg="#94a3b8",
                 font=("Segoe UI", 10)).place(x=s(142), y=s(114))

        tk.Frame(body, bg="#374151", height=1).place(x=s(36), y=s(170), width=w - s(72))
        rows = (("Author", APP_AUTHOR), ("GitHub", APP_URL), ("Licence", APP_LICENCE))
        for i, (label, value) in enumerate(rows):
            yy = s(186 + i * 28)
            tk.Label(body, text=label, bg=HEADER_BG, fg="#94a3b8", font=("Segoe UI", 10)).place(x=s(36), y=yy)
            tk.Label(body, text=value, bg=HEADER_BG, fg="#93c5fd" if label == "GitHub" else "white",
                     font=("Segoe UI", 10)).place(x=s(120), y=yy)
        tk.Label(body, text="Loading...", bg=HEADER_BG, fg="#6b7280",
                 font=("Segoe UI", 9)).place(relx=1.0, rely=1.0, x=-s(14), y=-s(10), anchor="se")
        win.update()

    def close(self):
        self.win.destroy()


# --------------------------------------------------------------------------- application

class App:
    COLUMNS = (("severity", "Severity", 85, False), ("check_id", "ID", 105, False),
               ("title", "Finding", 300, True), ("location", "Location", 190, True),
               ("device", "Device", 110, False))

    def __init__(self, root: tk.Tk, initial: list[str]):
        self.root = root
        self.files: list[str] = []
        self.results: list = []      # (path, meta, findings) per audited file
        self.visible: list = []      # (path, meta, finding) rows currently in the table
        self.sort_col, self.sort_rev = "severity", False
        self.sev_on = {s: True for s in SEVERITIES}
        self.chips: dict[str, tk.Label] = {}
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_: self.refresh_tree())

        self._setup_window()
        self._setup_styles()
        self._build_ui()
        self._bind_keys()
        self.refresh_files()
        self.update_chips()
        self.show_welcome()
        if initial:
            self.add_paths(initial)
            self.root.after(150, self.run_audit)

    # ---- setup
    def _setup_window(self):
        self.root.title(APP_TITLE)
        # Open at roughly 80% of the screen, centred.
        sw, sh = self.root.winfo_screenwidth(), self.root.winfo_screenheight()
        w, h = min(1320, int(sw * 0.85)), min(900, int(sh * 0.85))
        self.root.geometry(f"{w}x{h}+{(sw - w) // 2}+{max((sh - h) // 3, 0)}")
        self.root.minsize(920, 620)
        try:
            self.root.iconbitmap(default=resource_path("fortiaudit.ico"))
        except tk.TclError:
            pass

    def _setup_styles(self):
        style = ttk.Style(self.root)
        if "vista" in style.theme_names():
            style.theme_use("vista")
        base = tkfont.nametofont("TkDefaultFont")
        base.configure(family="Segoe UI", size=10)
        for name in ("TkTextFont", "TkMenuFont", "TkHeadingFont"):
            tkfont.nametofont(name).configure(family="Segoe UI", size=10)
        self.font_bold = tkfont.Font(family="Segoe UI", size=10, weight="bold")
        self.font_title = tkfont.Font(family="Segoe UI Semibold", size=17)
        self.font_sub = tkfont.Font(family="Segoe UI", size=10)
        self.font_detail_title = tkfont.Font(family="Segoe UI Semibold", size=14)
        self.font_section = tkfont.Font(family="Segoe UI Semibold", size=11)
        self.font_mono = tkfont.Font(family="Consolas", size=10)
        style.configure("Treeview", rowheight=int(base.metrics("linespace") * 1.7))
        style.configure("Treeview.Heading", font=self.font_bold)
        style.configure("TButton", padding=(10, 5))
        style.configure("Accent.TButton", font=self.font_bold, padding=(18, 6))
        style.configure("TLabelframe.Label", font=self.font_bold)

    def _build_ui(self):
        # Header band
        header = tk.Frame(self.root, bg=HEADER_BG)
        header.pack(fill="x")
        # Right: version, author, GitHub link (clickable) and licence, as on the splash screen
        info = tk.Frame(header, bg=HEADER_BG)
        info.pack(side="right", anchor="e", padx=20, pady=10)
        link_font = tkfont.Font(font=self.font_sub)
        link_font.configure(underline=True)
        rows = (("Version", f"V{APP_VERSION}"), ("Author", APP_AUTHOR), ("GitHub", APP_URL),
                ("Licence", APP_LICENCE))
        for r, (label, value) in enumerate(rows):
            tk.Label(info, text=label, bg=HEADER_BG, fg="#94a3b8", font=self.font_sub).grid(
                row=r, column=0, sticky="w", padx=(0, 10))
            if label == "GitHub":
                self.github_link = lbl = tk.Label(info, text=value, bg=HEADER_BG, fg="#93c5fd",
                                                  font=link_font, cursor="hand2")
                lbl.bind("<Button-1>", lambda _e: webbrowser.open(APP_URL))
                lbl.bind("<Enter>", lambda _e, w=lbl: w.configure(fg="white"))
                lbl.bind("<Leave>", lambda _e, w=lbl: w.configure(fg="#93c5fd"))
            else:
                lbl = tk.Label(info, text=value, bg=HEADER_BG, fg="white", font=self.font_sub)
            lbl.grid(row=r, column=1, sticky="w")

        # Left: name and purpose
        tk.Label(header, text=f"{APP_NAME}  V{APP_VERSION}", bg=HEADER_BG, fg="white",
                 font=self.font_title).pack(anchor="w", padx=20, pady=(14, 0))
        tk.Label(header, text="Find security weaknesses in FortiGate configuration backups. "
                 "Files are analysed on this computer only.", bg=HEADER_BG, fg="#cbd5e1",
                 font=self.font_sub).pack(anchor="w", padx=20, pady=(0, 14))

        # Toolbar
        bar = ttk.Frame(self.root, padding=(14, 10, 14, 4))
        bar.pack(fill="x")
        ttk.Button(bar, text="Add files...", command=self.add_files).pack(side="left")
        ttk.Button(bar, text="Add folder...", command=self.add_folder).pack(side="left", padx=(6, 0))
        ttk.Button(bar, text="Remove", command=self.remove_selected).pack(side="left", padx=(6, 0))
        ttk.Button(bar, text="Clear all", command=self.clear_all).pack(side="left", padx=(6, 0))
        self.run_btn = ttk.Button(bar, text="Run audit  ▶", style="Accent.TButton", command=self.run_audit)
        self.run_btn.pack(side="right")
        self.search_entry = ttk.Entry(bar, textvariable=self.search_var, width=28)
        self.search_entry.pack(side="right", padx=(0, 18))
        ttk.Label(bar, text="Search findings:").pack(side="right", padx=(0, 6))

        # Bottom bar (packed before the pane so it always stays visible)
        bottom = ttk.Frame(self.root, padding=(14, 6, 14, 10))
        bottom.pack(side="bottom", fill="x")
        self.export_btn = ttk.Menubutton(bottom, text="Export report", direction="above")
        self.export_menu = tk.Menu(self.export_btn, tearoff=False)
        for label, ext, _name in self.EXPORT_TYPES:
            self.export_menu.add_command(label=label, command=lambda e=ext: self.export_report(e))
        self.export_btn.configure(menu=self.export_menu)
        self.export_btn.pack(side="left")
        ttk.Button(bottom, text="Copy finding", command=self.copy_finding).pack(side="left", padx=(6, 0))
        ttk.Button(bottom, text="About", command=self.show_about).pack(side="right")
        self.status = ttk.Label(bottom, text="", foreground="#4b5563")
        self.status.pack(side="right", padx=12)

        panes = ttk.Panedwindow(self.root, orient="vertical")
        panes.pack(fill="both", expand=True, padx=14, pady=4)

        # Files
        files_frame = ttk.Labelframe(panes, text="Configuration files", padding=8)
        self.file_list = tk.Listbox(files_frame, height=4, selectmode="extended", activestyle="none",
                                    relief="flat", highlightthickness=1, highlightcolor="#93c5fd",
                                    highlightbackground="#d1d5db", font=self.font_sub)
        fscroll = ttk.Scrollbar(files_frame, orient="vertical", command=self.file_list.yview)
        self.file_list.configure(yscrollcommand=fscroll.set)
        self.file_list.pack(side="left", fill="both", expand=True)
        fscroll.pack(side="right", fill="y")
        self.file_hint = tk.Label(self.file_list, bg="white", fg="#6b7280", font=self.font_sub,
                                  text="No files yet. Click 'Add files...' or 'Add folder...' to choose "
                                       "FortiGate backups (.conf).")
        panes.add(files_frame, weight=1)

        # Findings (left) and details (right)
        lower = ttk.Panedwindow(panes, orient="horizontal")
        panes.add(lower, weight=6)
        self.findings_frame = ttk.Labelframe(lower, text="Findings", padding=8)
        filt = ttk.Frame(self.findings_frame)
        filt.pack(fill="x", pady=(0, 8))
        ttk.Label(filt, text="Show:").pack(side="left", padx=(0, 6))
        for sev in SEVERITIES:
            chip = tk.Label(filt, text=sev.title(), padx=10, pady=3, cursor="hand2", font=self.font_bold)
            chip.pack(side="left", padx=2)
            chip.bind("<Button-1>", lambda _e, s=sev: self.toggle_severity(s))
            self.chips[sev] = chip

        table = ttk.Frame(self.findings_frame)
        table.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(table, columns=[c[0] for c in self.COLUMNS], show="headings",
                                 selectmode="browse")
        for key, label, width, stretch in self.COLUMNS:
            self.tree.heading(key, text=label, command=lambda k=key: self.sort_by(k))
            self.tree.column(key, width=width, minwidth=60, stretch=stretch, anchor="w")
        for sev in SEVERITIES:
            self.tree.tag_configure(sev, background=SEV_TINT[sev])
        vs = ttk.Scrollbar(table, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vs.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vs.pack(side="right", fill="y")
        self.tree.bind("<<TreeviewSelect>>", lambda _e: self.show_selected())
        self.tree.bind("<Configure>", lambda e: self._fit_columns(e.width))
        lower.add(self.findings_frame, weight=3)

        # Details
        detail_frame = ttk.Labelframe(lower, text="Details", padding=8)
        self.detail = tk.Text(detail_frame, wrap="word", relief="flat", padx=14, pady=10, width=50,
                              font=self.font_sub, bg="white", cursor="arrow", highlightthickness=0,
                              spacing1=1, spacing3=1)
        dscroll = ttk.Scrollbar(detail_frame, orient="vertical", command=self.detail.yview)
        self.detail.configure(yscrollcommand=dscroll.set)
        self.detail.pack(side="left", fill="both", expand=True)
        dscroll.pack(side="right", fill="y")
        d = self.detail
        d.tag_configure("title", font=self.font_detail_title, spacing3=6)
        d.tag_configure("h2", font=self.font_section, foreground="#111827", spacing1=14, spacing3=4)
        d.tag_configure("label", font=self.font_bold, foreground="#374151")
        d.tag_configure("glance", lmargin1=10, lmargin2=10, background="#f8fafc", spacing1=2, spacing3=2)
        d.tag_configure("muted", foreground="#6b7280")
        d.tag_configure("mono", font=self.font_mono)
        d.tag_configure("code", font=self.font_mono, background="#f3f4f6", lmargin1=14, lmargin2=14,
                        spacing1=0, spacing3=0, wrap="none")
        d.tag_configure("para", spacing3=6)
        d.tag_configure("link", foreground="#1d4ed8", underline=True)
        d.tag_bind("link", "<Enter>", lambda _e: d.configure(cursor="hand2"))
        d.tag_bind("link", "<Leave>", lambda _e: d.configure(cursor="arrow"))
        for sev in SEVERITIES:
            d.tag_configure("sev_" + sev, foreground="white", background=SEV_SOLID[sev], font=self.font_bold)
        lower.add(detail_frame, weight=2)
        self.panes, self.lower = panes, lower
        self.root.after(60, self._place_sashes)

    def _fit_columns(self, width: int):
        """Keep all columns visible: fixed widths for short columns, the rest shared by Finding/Location."""
        unit = tkfont.nametofont("TkDefaultFont").measure("0")
        fixed = {"severity": unit * 10, "check_id": unit * 11, "device": unit * 12}
        rest = max(width - sum(fixed.values()) - 4, unit * 30)
        widths = dict(fixed, title=int(rest * 0.58), location=rest - int(rest * 0.58))
        for key, w in widths.items():
            self.tree.column(key, width=w, stretch=False)

    def _place_sashes(self):
        """Files list ~14% of the height; findings table ~57% of the width, details the rest."""
        self.root.update_idletasks()
        h, w = self.panes.winfo_height(), self.lower.winfo_width()
        if h < 200 or w < 300:
            self.root.after(60, self._place_sashes)
            return
        line = tkfont.nametofont("TkDefaultFont").metrics("linespace")
        self.panes.sashpos(0, max(int(h * 0.14), line * 5))
        self.lower.sashpos(0, int(w * 0.57))

    def _bind_keys(self):
        self.root.bind("<Control-o>", lambda _e: self.add_files())
        self.root.bind("<F5>", lambda _e: self.run_audit())
        self.root.bind("<Control-e>", lambda _e: self.export_report())
        self.root.bind("<Control-f>", lambda _e: (self.search_entry.focus_set(), "break")[1])
        self.file_list.bind("<Delete>", lambda _e: self.remove_selected())

    # ---- file list
    def add_files(self):
        paths = filedialog.askopenfilenames(
            parent=self.root, title="Choose FortiGate configuration files",
            filetypes=[("FortiGate configuration", "*.conf *.cfg *.txt"), ("All files", "*.*")])
        if paths:
            self.add_paths(paths)

    def add_folder(self):
        folder = filedialog.askdirectory(parent=self.root, title="Choose a folder of FortiGate backups")
        if not folder:
            return
        before = len(self.files)
        self.add_paths([folder])
        if len(self.files) == before:
            messagebox.showinfo(APP_NAME, f"No new .conf or .cfg files were found in:\n{folder}",
                                parent=self.root)

    def add_paths(self, paths):
        for p in paths:
            p = os.path.abspath(p)
            if os.path.isdir(p):
                for dirpath, _dirs, names in os.walk(p):
                    for n in sorted(names):
                        if n.lower().endswith(FOLDER_EXTENSIONS):
                            self._add_file(os.path.join(dirpath, n))
            elif os.path.isfile(p):
                self._add_file(p)
        self.refresh_files()

    def _add_file(self, path):
        if os.path.normcase(path) not in {os.path.normcase(f) for f in self.files}:
            self.files.append(path)

    def remove_selected(self):
        for i in reversed(self.file_list.curselection()):
            del self.files[i]
        self.refresh_files()

    def clear_all(self):
        self.files.clear()
        self.results = []
        self.refresh_files()
        self.update_chips()
        self.refresh_tree()
        self.show_welcome()

    def refresh_files(self):
        self.file_list.delete(0, "end")
        for f in self.files:
            self.file_list.insert("end", "  " + f)
        if self.files:
            self.file_hint.place_forget()
        else:
            self.file_hint.place(relx=0.5, rely=0.5, anchor="center")
        self.set_status()

    # ---- audit
    def run_audit(self):
        if not self.files:
            messagebox.showinfo(APP_NAME, "Add one or more FortiGate configuration files first.",
                                parent=self.root)
            return
        self.root.configure(cursor="watch")
        self.run_btn.state(["disabled"])
        self.root.update_idletasks()
        results, errors, odd = [], [], []
        try:
            for path in self.files:
                try:
                    with open(path, encoding="utf-8", errors="replace") as fh:
                        text = fh.read()
                except OSError as exc:
                    errors.append(f"{os.path.basename(path)}: {exc.strerror or exc}")
                    continue
                if not re.search(r"^\s*config\s+\S", text, re.M):
                    odd.append(os.path.basename(path))
                try:
                    auditor = engine.Auditor(path, text)
                    findings = auditor.run()
                except Exception as exc:  # keep going if one file trips the parser
                    errors.append(f"{os.path.basename(path)}: could not be analysed ({exc})")
                    continue
                findings.sort(key=lambda f: (engine.SEV_RANK[f.severity], f.check_id, f.location))
                results.append((path, auditor.meta, findings))
        finally:
            self.root.configure(cursor="")
            self.run_btn.state(["!disabled"])

        self.results = results
        self.update_chips()
        self.refresh_tree()
        if self.visible:
            first = self.tree.get_children()[0]
            self.tree.selection_set(first)
            self.tree.focus(first)
        else:
            self.show_welcome()
        if odd:
            messagebox.showwarning(APP_NAME, "These files don't look like FortiGate configurations, so "
                                   "their results may be empty or misleading:\n\n" + "\n".join(odd),
                                   parent=self.root)
        if errors:
            messagebox.showerror(APP_NAME, "Some files could not be audited:\n\n" + "\n".join(errors),
                                 parent=self.root)

    # ---- findings table
    def toggle_severity(self, sev):
        self.sev_on[sev] = not self.sev_on[sev]
        self.update_chips()
        self.refresh_tree()

    def update_chips(self):
        counts = {s: 0 for s in SEVERITIES}
        for _, _, fs in self.results:
            for f in fs:
                counts[f.severity] += 1
        for sev, chip in self.chips.items():
            on = self.sev_on[sev]
            chip.configure(text=f"{sev.title()}  {counts[sev]}",
                           bg=SEV_SOLID[sev] if on else CHIP_OFF_BG,
                           fg="white" if on else CHIP_OFF_FG)

    def _sort_key(self, row):
        path, meta, f = row
        return {
            "severity": (engine.SEV_RANK[f.severity], f.check_id),
            "check_id": (f.check_id, engine.SEV_RANK[f.severity]),
            "title": (f.title.lower(),),
            "location": (f.location.lower(),),
            "device": (device_name(path, meta).lower(), engine.SEV_RANK[f.severity]),
        }[self.sort_col]

    def sort_by(self, col):
        self.sort_rev = not self.sort_rev if self.sort_col == col else False
        self.sort_col = col
        self.refresh_tree()

    def refresh_tree(self):
        query = self.search_var.get().strip().lower()
        rows, total = [], 0
        for path, meta, fs in self.results:
            for f in fs:
                total += 1
                if not self.sev_on[f.severity]:
                    continue
                if query:
                    hay = " ".join((f.title, f.check_id, f.location, f.detail, f.recommendation,
                                    device_name(path, meta), path)).lower()
                    if query not in hay:
                        continue
                rows.append((path, meta, f))
        rows.sort(key=self._sort_key, reverse=self.sort_rev)
        prev = self.selected_row()
        prev_finding = prev[2] if prev else None
        self.visible = rows

        self.tree.delete(*self.tree.get_children())
        keep = None
        for i, (path, meta, f) in enumerate(rows):
            self.tree.insert("", "end", iid=str(i), tags=(f.severity,),
                             values=(f.severity.title(), f.check_id, f.title, f.location,
                                     device_name(path, meta)))
            if f is prev_finding:
                keep = str(i)
        if keep is not None:
            self.tree.selection_set(keep)
            self.tree.see(keep)
        elif self.results:
            self._write_detail([("Select a finding above to see what was found and how to fix it.", "muted")])
        for key, label, _w, _s in self.COLUMNS:
            arrow = (" ▼" if self.sort_rev else " ▲") if key == self.sort_col else ""
            self.tree.heading(key, text=label + arrow)
        self.findings_frame.configure(
            text=f"Findings ({len(rows)} of {total} shown)" if self.results else "Findings")
        self.set_status()

    # ---- detail pane
    def _write_detail(self, chunks):
        """chunks: (text, tags) pairs. A tags value of ('link', url) makes a clickable link."""
        d = self.detail
        d.configure(state="normal")
        d.delete("1.0", "end")
        n = 0
        for text, tags in chunks:
            if isinstance(tags, tuple) and len(tags) == 2 and tags[0] == "link":
                tag = f"link{n}"
                n += 1
                d.tag_bind(tag, "<Button-1>", lambda _e, u=tags[1]: webbrowser.open(u))
                d.insert("end", text, ("link", tag))
            else:
                d.insert("end", text, tags)
        d.configure(state="disabled")
        d.yview_moveto(0)

    @staticmethod
    def _long_text(text):
        """Detailed text as chunks: prose paragraphs, and CLI examples as code blocks."""
        chunks = []
        for para in text.split("\n\n"):
            if engine.is_cli_block(para):
                chunks.append((para + "\n", "code"))
                chunks.append(("\n", ()))
            else:
                chunks.append((para + "\n", "para"))
        return chunks

    def show_welcome(self):
        self._write_detail([
            ("How to use\n", "title"),
            ("1.  Add FortiGate configuration backups (System > Configuration > Backup, or the output of "
             "'show full-configuration').\n", ()),
            ("2.  Click Run audit (F5).\n", ()),
            ("3.  Click a finding to see what was found and how to fix it. Use the coloured buttons and the "
             "search box to filter.\n", ()),
            ("4.  Export report saves the findings shown as HTML, Word, PDF, CSV (Excel), JSON or text.\n\n", ()),
            ("Tip: you can also drag configuration files onto the program's icon to open and audit them.",
             "muted"),
        ])

    def selected_row(self):
        sel = self.tree.selection()
        return self.visible[int(sel[0])] if sel else None

    def show_selected(self):
        row = self.selected_row()
        if not row:
            return
        path, meta, f = row
        dev = device_name(path, meta)
        extra = ", ".join(x for x in (meta.get("model"),
                                      f"FortiOS {meta['version']}" if meta.get("version") else "") if x)
        chunks = [
            (f"{f.title}\n", "title"),
            (f" {f.severity.upper()} ", "sev_" + f.severity),
            (f"   {f.check_id}\n", "muted"),
            ("At a glance\n", "h2"),
            ("Description:  ", ("label", "glance")), (f"{f.summary or f.title}\n", "glance"),
            ("Risk:  ", ("label", "glance")), (f"{f.risk_summary or '-'}\n", "glance"),
            ("Remediation:  ", ("label", "glance")), (f"{f.fix_summary or f.recommendation}\n", "glance"),
            ("On this device\n", "h2"),
            ("Device:  ", "label"), (f"{dev}" + (f"  ({extra})" if extra else "") + "\n", ()),
            ("File:  ", "label"), (f"{path}\n", "muted"),
            ("Location:  ", "label"), (f"{f.location}\n", "mono"),
            ("Evidence:  ", "label"), (f"{f.detail}\n", ()),
        ]
        for heading, text in (("Description", f.description), ("Risk", f.risk), ("Remediation", f.remediation)):
            if text:
                chunks.append((heading + "\n", "h2"))
                chunks.extend(self._long_text(text))
        if f.references:
            chunks.append(("More information (Fortinet)\n", "h2"))
            for ref in f.references:
                chunks.append(("• ", ()))
                chunks.append((ref["title"], ("link", ref["url"])))
                chunks.append(("\n", ()))
        self._write_detail(chunks)

    # ---- actions
    def copy_finding(self):
        row = self.selected_row()
        if not row:
            messagebox.showinfo(APP_NAME, "Select a finding first.", parent=self.root)
            return
        path, meta, f = row
        text = "\n".join([f"Device: {device_name(path, meta)} ({path})", *engine.format_finding(f)]) + "\n"
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.set_status("Finding copied to the clipboard.")

    EXPORT_TYPES = [  # (menu label, extension, file-dialog filter name)
        ("HTML report (.html)", ".html", "HTML report"),
        ("Word document (.docx)", ".docx", "Word document"),
        ("PDF document (.pdf)", ".pdf", "PDF document"),
        ("CSV for Excel (.csv)", ".csv", "CSV for Excel"),
        ("JSON (.json)", ".json", "JSON"),
        ("Plain text (.txt)", ".txt", "Plain text"),
    ]

    def export_report(self, ext: str | None = None):
        """Export the findings currently shown. ext picks the format; None lets the dialog decide."""
        if not self.results:
            messagebox.showinfo(APP_NAME, "Run an audit first, then export the report.", parent=self.root)
            return
        stamp = datetime.datetime.now().strftime("%Y-%m-%d")
        types = self.EXPORT_TYPES
        if ext:  # put the chosen format first so the dialog defaults to it
            types = sorted(types, key=lambda t: t[1] != ext)
        default = ext or ".html"
        target = filedialog.asksaveasfilename(
            parent=self.root, title="Export report (the findings currently shown)",
            initialfile=f"fortigate-audit-{stamp}{default}", defaultextension=default,
            filetypes=[(name, "*" + e) for _label, e, name in types])
        if not target:
            return
        if os.path.splitext(target)[1].lower() not in reports.FORMATS:
            target += default
        shown = {id(f) for _, _, f in self.visible}
        results = [(p, m, [f for f in fs if id(f) in shown]) for p, m, fs in self.results]
        sevs = [s.title() for s in SEVERITIES if self.sev_on[s]]
        scope = "Severities shown: " + (", ".join(sevs) or "none") + "."
        if self.search_var.get().strip():
            scope += f' Filtered by search "{self.search_var.get().strip()}".'

        kind = reports.FORMATS[os.path.splitext(target)[1].lower()]
        self.set_status(f"Creating {kind}...")
        self.root.configure(cursor="watch")
        self.root.update()
        try:
            reports.export(results, target, scope)
        except PermissionError:
            messagebox.showerror(APP_NAME, f"Could not save the report. Is it open in another program?\n\n{target}",
                                 parent=self.root)
            self.set_status()
            return
        except (OSError, reports.PdfError, ValueError) as exc:
            messagebox.showerror(APP_NAME, f"Could not save the report:\n{exc}", parent=self.root)
            self.set_status()
            return
        finally:
            self.root.configure(cursor="")
        self.set_status(f"{kind} saved: {target}")
        if messagebox.askyesno(APP_NAME, f"Report saved to:\n{target}\n\nOpen it now?", parent=self.root):
            try:
                os.startfile(target)  # type: ignore[attr-defined]
            except (OSError, AttributeError):
                pass

    def show_about(self):
        messagebox.showinfo(
            f"About {APP_NAME}",
            f"{APP_NAME} V{APP_VERSION}\n\nAuthor: {APP_AUTHOR}\nGitHub: {APP_URL}\nLicence: {APP_LICENCE}\n\n"
            f"Checks FortiGate (FortiOS) configuration files for security "
            f"weaknesses: admin access, encryption, interfaces, firewall policies, VIPs, VPNs, SNMP, "
            f"logging and more.\n\nFiles are read locally; nothing is sent anywhere.\n\n{engine.NOTE}",
            parent=self.root)

    def set_status(self, text: str | None = None):
        if text is None:
            n = len(self.files)
            text = f"{n} file{'s' if n != 1 else ''} selected"
            if self.results:
                total = sum(len(fs) for _, _, fs in self.results)
                text += f"  •  {len(self.results)} audited, {total} findings"
        self.status.configure(text=text)


def main():
    enable_dpi_awareness()
    root = tk.Tk()
    root.withdraw()                         # keep the main window hidden while the splash shows
    files = [a for a in sys.argv[1:] if os.path.exists(a)]
    splash = Splash(root)

    def start():
        App(root, files)                    # build the main window while it is still hidden
        splash.close()
        root.deiconify()

    root.after(SPLASH_MS, start)
    root.mainloop()


if __name__ == "__main__":
    main()
