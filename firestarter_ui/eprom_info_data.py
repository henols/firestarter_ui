"""Data shaping for the EPROM info dialog, with no Qt.

Uses the same presenter and database as the ``firestarter info`` CLI command so
the UI always shows what the CLI shows.
"""

INFO_FIELDS = (
    ("Name", "name"),
    ("Manufacturer", "manufacturer"),
    ("Cannot program", "cannot_program"),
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
