"""Dialog showing EPROM details, package pinout and shield jumper settings."""

import tkinter as tk
from tkinter import ttk

from firestarter_ui.eprom_info_data import (
    BOTTOM,
    REV01_HEADERS,
    TOP,
    info_rows,
    jumper_models,
    pinout_model,
)

_PIN_H = 22
_BODY_W = 120
_LABEL_W = 90
_NUM_W = 24


def draw_pinout(canvas, model):
    """Draw a DIP package: pin 1 top-left, numbering counter-clockwise."""
    n = len(model["left"])
    top = 30
    height = n * _PIN_H + 20
    x0 = _LABEL_W + _NUM_W
    x1 = x0 + _BODY_W
    canvas.create_text(
        (x0 + x1) / 2, 12, text=model["title"], font=("TkDefaultFont", 10, "bold")
    )
    canvas.create_rectangle(x0, top, x1, top + height, fill="#2b2b2b", outline="black")
    canvas.create_arc(
        (x0 + x1) / 2 - 12, top - 12, (x0 + x1) / 2 + 12, top + 12,
        start=180, extent=180, fill="white", outline="black",
    )
    for i in range(n):
        y = top + 20 + i * _PIN_H
        for side, items in (("l", model["left"]), ("r", model["right"])):
            num, name = items[i]
            if side == "l":
                canvas.create_rectangle(x0 - _NUM_W, y - 6, x0, y + 6, fill="#c0c0c0")
                canvas.create_text(x0 - _NUM_W - 4, y, text=name, anchor="e")
                canvas.create_text(x0 + 6, y, text=str(num), anchor="w", fill="white")
            else:
                canvas.create_rectangle(x1, y - 6, x1 + _NUM_W, y + 6, fill="#c0c0c0")
                canvas.create_text(x1 + _NUM_W + 4, y, text=name, anchor="w")
                canvas.create_text(x1 - 6, y, text=str(num), anchor="e", fill="white")
    canvas.configure(
        width=x1 + _NUM_W + _LABEL_W, height=top + height + 10, scrollregion=(0, 0, x1 + _NUM_W + _LABEL_W, top + height + 10)
    )


def _pad(canvas, x, y, label, square=False, filled=False):
    r = 6
    shape = canvas.create_rectangle if square else canvas.create_oval
    shape(x - r, y - r, x + r, y + r, fill="#d4a017" if filled else "white", outline="black")
    canvas.create_text(x - r - 4, y, text=label, anchor="e")


def draw_jumper_block(canvas, block, y0):
    """Draw one shield-revision block starting at y0; return the next free y."""
    canvas.create_text(
        10, y0, text=f"Shield revision {block['revision']}", anchor="w",
        font=("TkDefaultFont", 10, "bold"),
    )
    y = y0 + 20
    x = 60
    bottom = y
    for j in block["jumpers"]:
        pos = j["position"]
        if j["key"] in {h[0] for h in REV01_HEADERS}:
            top_l, com_l, bot_l = j["labels"]
            canvas.create_text(x, y, text=j["name"], font=("TkDefaultFont", 9, "bold"))
            ys = (y + 22, y + 52, y + 82)
            _pad(canvas, x, ys[0], top_l, square=True)
            _pad(canvas, x, ys[1], com_l)
            _pad(canvas, x, ys[2], bot_l)
            if pos in (TOP, BOTTOM):
                end = ys[0] if pos == TOP else ys[2]
                canvas.create_line(x, ys[1], x, end, width=7, fill="#d4a017")
            canvas.create_text(x - 40, ys[2] + 22, text=j["selected_label"], anchor="w")
            x += 130
            bottom = max(bottom, ys[2] + 30)
        else:
            canvas.create_text(x - 40, y + 10, text=j["name"], anchor="w",
                               font=("TkDefaultFont", 9, "bold"))
            px = x + 40
            canvas.create_oval(px - 6, y + 4, px + 6, y + 16, fill="white")
            canvas.create_rectangle(px + 30, y + 4, px + 42, y + 16, fill="white")
            if pos == "closed":
                canvas.create_line(px, y + 10, px + 36, y + 10, width=7, fill="#d4a017")
            if pos in ("pole28", "pole24"):
                canvas.create_text(px + 60, y + 10, text=j["selected_label"], anchor="w")
            bottom = max(bottom, y + 30)
    for j in block["jumpers"]:
        if j["instruction"]:
            bottom += 14
            canvas.create_text(10, bottom, text=f"{j['name']}: {j['instruction']}", anchor="w")
    for note in block["notes"]:
        bottom += 14
        canvas.create_text(10, bottom, text=note, anchor="w", fill="#a05000")
    return bottom + 30


class EpromInfoDialog(tk.Toplevel):
    def __init__(self, parent, eprom_name, info):
        super().__init__(parent)
        self.transient(parent)
        self.title(f"EPROM Info - {eprom_name}")
        self.geometry("560x640")
        self.bind("<Escape>", lambda e: self.destroy())

        notebook = ttk.Notebook(self)
        notebook.pack(fill=tk.BOTH, expand=True, padx=8, pady=8)

        props = ttk.Frame(notebook, padding=10)
        notebook.add(props, text="Details")
        for r, (label, value) in enumerate(info_rows(info)):
            ttk.Label(props, text=f"{label}:", font=("TkDefaultFont", 9, "bold")).grid(
                row=r, column=0, sticky="nw", padx=(0, 10), pady=2
            )
            ttk.Label(props, text=value, wraplength=360, justify=tk.LEFT).grid(
                row=r, column=1, sticky="nw", pady=2
            )
        if info.get("no_pinout_warning"):
            ttk.Label(props, text=str(info["no_pinout_warning"]), foreground="#a05000",
                      wraplength=480).grid(columnspan=2, sticky="w", pady=8)

        model = pinout_model(info)
        if model:
            pin_tab = ttk.Frame(notebook)
            notebook.add(pin_tab, text="Package")
            canvas = tk.Canvas(pin_tab, background="white")
            canvas.pack(fill=tk.BOTH, expand=True)
            draw_pinout(canvas, model)

        blocks = jumper_models(info)
        jump_tab = ttk.Frame(notebook)
        notebook.add(jump_tab, text="Jumpers")
        if blocks:
            canvas = tk.Canvas(jump_tab, background="white")
            scroll = ttk.Scrollbar(jump_tab, orient=tk.VERTICAL, command=canvas.yview)
            canvas.configure(yscrollcommand=scroll.set)
            scroll.pack(side=tk.RIGHT, fill=tk.Y)
            canvas.pack(fill=tk.BOTH, expand=True)
            y = 20
            for block in blocks:
                y = draw_jumper_block(canvas, block, y)
            canvas.configure(scrollregion=(0, 0, 520, y))
        else:
            ttk.Label(
                jump_tab, text=str(info.get("jumper_note") or "No jumper data available."),
                wraplength=480, padding=10,
            ).pack(anchor="w")

        ttk.Button(self, text="Close", command=self.destroy).pack(pady=(0, 8))
