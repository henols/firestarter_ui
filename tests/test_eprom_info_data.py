from firestarter_ui.eprom_info_data import info_rows, pinout_model

INFO = {
    "name": "W27C512",
    "manufacturer": "Winbond",
    "pin_count": 28,
    "chip_id_hex": "0xda08",
    "dip_layout": {
        "title": "28-DIP package",
        "pin_pairs": [
            {"left_name": "A15", "left_num": 1, "right_num": 28, "right_name": "VCC"},
            {"left_name": "A12", "left_num": 2, "right_num": 27, "right_name": "A14"},
        ],
    },
}


def test_info_rows_skip_missing():
    rows = dict(info_rows(INFO))
    assert rows["Name"] == "W27C512"
    assert rows["Chip ID"] == "0xda08"
    assert "VPP" not in rows


def test_pinout_model():
    m = pinout_model(INFO)
    assert m["pin_count"] == 4
    assert m["left"][0] == (1, "A15")
    assert m["right"][0] == (28, "VCC")
    assert pinout_model({}) is None


def test_real_database_w27c512():
    from firestarter.database import EpromDatabase

    from firestarter_ui.eprom_info_data import get_eprom_info

    db = EpromDatabase()
    info = get_eprom_info(db, "W27C512")
    m = pinout_model(info)
    assert m["pin_count"] == 28
    assert m["left"][0] == (1, "A15")
    assert dict(m["right"])[22] == "OE/VPP"
    assert dict(info_rows(info))["Chip ID"] == "0xda08"
    assert get_eprom_info(db, "no-such-chip") is None
