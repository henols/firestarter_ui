"""Tk-free data shaping for the EPROM info dialog.

Uses the same presenter and database as the ``firestarter info`` CLI command so
the UI always shows what the CLI shows.
"""

# Positions of the jumper on a three-pin header: which end the common pin is bridged to.
TOP, BOTTOM = "top", "bottom"
_REV01_POSITIONS = {
    "jp1": {"5V": TOP, "A13": BOTTOM},
    "jp2": {"5V": TOP, "A17": BOTTOM},
    "jp3": {"32pin": TOP, "28pin": BOTTOM},
}
# Pin labels (top, common, bottom) of each Rev 0/1 header, in board order.
REV01_HEADERS = (
    ("jp2", "JP2", ("5V", "A", "A17")),
    ("jp1", "JP1", ("5V", "B", "A13")),
    ("jp3", "JP3", ("D", "VPP", "C")),
)

INFO_FIELDS = (
    ("Name", "name"),
    ("Manufacturer", "manufacturer"),
    ("Support status", "support_status"),
    ("Reason", "unsupported_reason"),
    ("Number of pins", "pin_count"),
    ("Memory size", "memory_size_hex"),
    ("Type", "type_str"),
    ("Can be erased", "can_erase_str"),
    ("VCC", "vcc_str"),
    ("Programming VCC", "programming_vcc_str"),
    ("VPP", "vpp_str"),
    ("Chip ID", "chip_id_hex"),
    ("Pulse delay", "pulse_delay_us_str"),
)


def get_eprom_info(db, name):
    """Return the structured info dict for ``name`` or None if it is unknown."""
    from firestarter.eprom_info import EpromConsolePresenter

    details = db.get_eprom(name)
    if not details:
        return None
    programmer_data = db.convert_to_programmer(details)
    raw_config, manufacturer = db.get_eprom_config(name)
    return EpromConsolePresenter(db).prepare_detailed_eprom_data(
        name, details, programmer_data, raw_config, manufacturer
    )


def info_rows(info):
    """Return ``[(label, text)]`` for the properties that are present."""
    rows = []
    for label, key in INFO_FIELDS:
        value = info.get(key)
        if value is None or value == "":
            continue
        rows.append((label, str(value)))
    return rows


def pinout_model(info):
    """Return ``{title, pin_count, left, right}`` for a DIP drawing, or None.

    ``left`` and ``right`` are lists of ``(pin_number, signal)`` from the top.
    """
    layout = info.get("dip_layout")
    if not layout or not layout.get("pin_pairs"):
        return None
    pairs = layout["pin_pairs"]
    return {
        "title": layout.get("title", ""),
        "pin_count": len(pairs) * 2,
        "left": [(p["left_num"], p["left_name"]) for p in pairs],
        "right": [(p["right_num"], p["right_name"]) for p in pairs],
    }


def jumper_models(info):
    """Return a list of revision blocks ready to draw.

    Each block is ``{revision, kind, jumpers, notes, drawing}``. ``jumpers`` is a
    list of ``{name, labels, position, instruction}`` where ``position`` is
    TOP/BOTTOM (three-pin), ``closed`` bool, or None when no jumper is fitted.
    """
    blocks = []
    for revision, block in (info.get("jumpers") or {}).items():
        jumpers = []
        for key, jumper in block.get("jumpers", {}).items():
            label = jumper.get("selected_label", "")
            entry = {
                "key": key,
                "name": key.upper(),
                "instruction": jumper.get("instruction", ""),
                "selected_label": label,
            }
            if key in _REV01_POSITIONS:
                entry["labels"] = next(h[2] for h in REV01_HEADERS if h[0] == key)
                entry["position"] = _REV01_POSITIONS[key].get(label)
            elif revision.startswith("2.0"):
                entry["position"] = "closed" if label == "Closed" else None
            else:
                entry["position"] = (
                    "pole28"
                    if label.startswith("28-pin")
                    else "pole24"
                    if label.startswith("24-pin")
                    else None
                )
            jumpers.append(entry)
        blocks.append(
            {
                "revision": revision,
                "jumpers": jumpers,
                "notes": block.get("notes", []),
                "drawing": block.get("drawing", []),
            }
        )
    return blocks
