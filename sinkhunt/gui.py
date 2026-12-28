"""Tkinter front end for SinkHunt. Launch with python -m sinkhunt.gui."""

import json
from pathlib import Path
from queue import Empty, SimpleQueue
from threading import Thread
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText

from . import ast_engine, cli, engine, osv, report


def scan_project(target, mode, minimum, offline):
    root = cli.fetch(target)
    manifest = root / "Cargo.toml"
    if not manifest.is_file() or not engine.local(manifest, root):
        raise ValueError("Choose a Rust project folder containing Cargo.toml.")

    notes = []
    # ast_engine handles missing tree-sitter and records the fallback in notes.
    scanner = ast_engine if mode == "ast" else engine
    leads = scanner.scan(root, notes)
    if offline:
        notes.append("OSV skipped in offline mode.")
    else:
        leads.extend(osv.audit(root, notes))
    return report.build(leads, notes, minimum)


def write_report(path, data):
    renderers = {".md": report.markdown, ".markdown": report.markdown,
                 ".json": lambda value: json.dumps(value, indent=2),
                 ".sarif": report.sarif}
    render = renderers.get(path.suffix.lower())
    if render is None:
        raise ValueError("Choose a .md, .json, or .sarif filename.")
    body = render(data)
    with path.open("x", encoding="utf-8") as output:
        output.write(body)


class SinkHunt(ttk.Frame):
    def __init__(self, root):
        super().__init__(root, padding=12)
        self.pack(fill="both", expand=True)
        self.data = None
        self.results = SimpleQueue()

        top = ttk.Frame(self)
        top.pack(fill="x")
        ttk.Label(top, text="Folder or git URL").pack(side="left")
        self.target = ttk.Entry(top)
        self.target.pack(side="left", fill="x", expand=True, padx=8)
        ttk.Button(top, text="Browse…", command=self.browse).pack(side="left")
        self.scan = ttk.Button(top, text="Scan", command=self.start)
        self.scan.pack(side="left", padx=(8, 0))

        options = ttk.Frame(self)
        options.pack(fill="x", pady=10)

        def dropdown(label, values):
            ttk.Label(options, text=label).pack(side="left")
            box = ttk.Combobox(options, values=values, state="readonly", width=10)
            box.current(0)
            box.pack(side="left", padx=(6, 18))
            return box

        self.mode = dropdown("Engine", ("regex", "ast"))
        self.minimum = dropdown("Minimum severity", engine.LEVELS)
        self.offline = tk.BooleanVar()
        ttk.Checkbutton(options, text="Offline (skip OSV)",
                        variable=self.offline).pack(side="left")

        table = ttk.Frame(self)
        table.pack(fill="both", expand=True)
        columns = ("Severity", "Rule (id)", "Location", "Title")
        self.tree = ttk.Treeview(table, columns=columns, show="headings",
                                 selectmode="browse", height=12)
        for name, width in zip(columns, (90, 180, 250, 350)):
            self.tree.heading(name, text=name, anchor="w")
            self.tree.column(name, width=width, minwidth=80, anchor="w")
        for level, color in (("high", "#b91c1c"), ("medium", "#ad5000"),
                             ("low", "#60656c")):
            self.tree.tag_configure(level, foreground=color)
        scroll = ttk.Scrollbar(table, command=self.tree.yview)
        scroll.pack(side="right", fill="y")
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self.show_details)

        self.summary = ttk.Label(self, text="Manual review leads only.", width=1)
        self.summary.pack(fill="x", pady=8)
        self.summary.bind("<Configure>", lambda e: self.summary.configure(wraplength=e.width))
        self.details = ScrolledText(self, height=9, wrap="word", state="disabled",
                                    padx=8, pady=6, width=1)
        self.details.pack(fill="x")
        footer = ttk.Frame(self)
        footer.pack(fill="x", pady=(10, 0))
        self.save = ttk.Button(footer, text="Save report…", command=self.save_report,
                               state="disabled")
        self.save.pack(side="right")
        self.status = ttk.Label(footer, text="Ready")
        self.status.pack(side="left")
        self.target.focus_set()

    def browse(self):
        folder = filedialog.askdirectory(parent=self)
        if folder:
            self.target.delete(0, "end")
            self.target.insert(0, folder)

    def start(self):
        target = self.target.get().strip()
        if not target:
            self.status.configure(text="Enter a folder or git URL.")
            return
        args = (target, self.mode.get(), self.minimum.get(), self.offline.get())
        self.scan.state(["disabled"])
        self.save.state(["disabled"])
        self.status.configure(text="Scanning…")
        self.summary.configure(text="")
        self.tree.delete(*self.tree.get_children())
        self.data = None
        self.show_details()

        # Only the main thread touches Tk, even if the window closes mid-scan.
        results = self.results

        def worker():
            try:
                results.put(scan_project(*args))
            except Exception as error:
                results.put(error)

        try:
            Thread(target=worker, daemon=True).start()
        except RuntimeError as error:
            results.put(error)
        self.after(60, self.poll)

    def poll(self):
        try:
            result = self.results.get_nowait()
        except Empty:
            self.after(60, self.poll)
            return
        self.scan.state(["!disabled"])
        if isinstance(result, Exception):
            self.status.configure(text="Scan failed")
            messagebox.showerror("Scan failed", str(result), parent=self)
            return

        self.data = result
        for index, lead in enumerate(result["leads"]):
            location = lead["file"]
            if lead["line"] is not None:
                location += f":{lead['line']}"
            level = lead["severity"]
            self.tree.insert("", "end", iid=str(index), tags=(level,),
                             values=(level, lead["id"], location, lead["title"]))
        counts = [f"{key.title()} {n}" for key, n in result["counts"].items()]
        self.summary.configure(text="  ·  ".join(counts + result["notes"]))
        status = "Scan complete" if result["leads"] else "No matching leads"
        if any("Falling back to regex" in note for note in result["notes"]):
            status += " — AST unavailable, used regex"
        self.status.configure(text=status)
        self.save.state(["!disabled"])
        if result["leads"]:
            self.tree.selection_set("0")

    def show_details(self, event=None):
        selection = self.tree.selection()
        self.details.configure(state="normal")
        self.details.delete("1.0", "end")
        if selection and self.data:
            lead = self.data["leads"][int(selection[0])]
            self.details.insert("end", f"Why: {lead['why']}\n\nCheck: {lead['check']}"
                                       f"\n\nSnippet:\n{lead['snippet']}")
        self.details.configure(state="disabled")

    def save_report(self):
        try:
            name = filedialog.asksaveasfilename(
                parent=self, title="Choose a new report filename", defaultextension=".md",
                filetypes=[("Markdown", "*.md"), ("JSON", "*.json"), ("SARIF", "*.sarif")])
            if name:
                write_report(Path(name), self.data)
                self.status.configure(text=f"Saved {Path(name).name}")
        except FileExistsError:
            messagebox.showerror("Save failed", "Choose a new filename.", parent=self)
        except Exception as error:
            messagebox.showerror("Save failed", str(error), parent=self)


def main():
    root = tk.Tk()
    root.title("SinkHunt — Rust code review")
    root.geometry("1000x650")
    root.minsize(680, 460)
    SinkHunt(root)
    root.mainloop()


if __name__ == "__main__":
    main()
