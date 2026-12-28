import csv
import io
import json
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import wifi_passwords as wp  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def networks():
    return {n.name: n for n in wp.read_profiles(FIXTURES)}


@pytest.fixture
def cli(monkeypatch):
    """Run main() on the sample profiles instead of this PC's real ones."""
    monkeypatch.setattr(wp, "load_networks", lambda: wp.read_profiles(FIXTURES))
    monkeypatch.setattr(wp.sys, "platform", "win32")
    return lambda *args: wp.main(list(args))


# ---------- reading profiles ----------

def test_reads_every_profile_sorted(networks):
    assert list(networks) == sorted(networks, key=str.casefold)
    assert len(networks) == 6


@pytest.mark.parametrize(
    ("name", "security", "password"),
    [
        ("HomeNetwork", "WPA2-Personal", "correct-horse-battery"),
        ("Yeni Ev 5G", "WPA3-Personal", 'şifre;with:special,chars\\"x"'),
        ("Kafe Misafir", "Open", "(open network, no password)"),
        ("Okul_Personel", "WPA2-Enterprise", "(work/school network: signs in with a user name)"),
        ("Eski Modem", "WEP", "ABCDE12345"),
        ("Çay Ocağı ☕", "WPA2-Personal", "çay-demlendi-42"),
    ],
)
def test_labels(networks, name, security, password):
    assert networks[name].security == security
    assert networks[name].password_text == password


def test_enterprise_is_not_called_open(networks):
    okul = networks["Okul_Personel"]
    assert okul.enterprise
    assert "open" not in okul.password_text


def test_weak_networks(networks):
    assert {n for n, net in networks.items() if net.weak} == {"Kafe Misafir", "Eski Modem"}


def test_unknown_authentication_is_shown_as_is():
    assert wp.Network("x", "SOMETHINGNEW", "AES", "k").security == "SOMETHINGNEW"


def test_table(networks):
    table = wp.format_table(list(networks.values()))
    assert "WPA2-Enterprise" in table
    assert "WEP !" in table
    assert "weak security" in table


# ---------- command line ----------

def test_filter(cli, capsys):
    assert cli("ev") == 0
    out = capsys.readouterr().out
    assert "Yeni Ev 5G" in out and "HomeNetwork" not in out


def test_filter_no_match(cli, capsys):
    assert cli("nothing-like-this") == 0
    assert "No saved Wi-Fi network matches" in capsys.readouterr().out


def test_hide(cli, capsys):
    assert cli("--hide") == 0
    out = capsys.readouterr().out
    assert "correct-horse-battery" not in out
    assert "\u2022" * 8 in out
    assert "(open network, no password)" in out


def test_not_windows(monkeypatch, capsys):
    monkeypatch.setattr(wp.sys, "platform", "linux")
    assert wp.main([]) == 1
    assert "only works on Windows" in capsys.readouterr().err


def test_export_error(monkeypatch, capsys):
    def boom(folder):
        raise wp.subprocess.CalledProcessError(1, "netsh")

    monkeypatch.setattr(wp.sys, "platform", "win32")
    monkeypatch.setattr(wp, "export_profiles", boom)
    assert wp.main([]) == 1
    assert "WLAN service" in capsys.readouterr().err


# ---------- --copy ----------

@pytest.fixture
def clipboard(monkeypatch):
    copied = []
    monkeypatch.setattr(wp, "copy_to_clipboard", copied.append)
    return copied


def test_copy(cli, clipboard, capsys):
    assert cli("--copy", "homenetwork") == 0
    assert clipboard == ["correct-horse-battery"]
    assert "correct-horse-battery" not in capsys.readouterr().out


def test_copy_needs_one_match(cli, clipboard, capsys):
    assert cli("--copy", "e") == 1
    assert "Several networks match" in capsys.readouterr().err
    assert clipboard == []


def test_copy_without_password(cli, clipboard, capsys):
    assert cli("--copy", "Okul_Personel") == 1
    assert "no password to copy" in capsys.readouterr().err


def test_copy_uses_clip_with_utf16(monkeypatch):
    calls = []
    monkeypatch.setattr(wp.subprocess, "run", lambda *a, **k: calls.append((a, k)))
    wp.copy_to_clipboard("şifre")
    (args, kwargs), = calls
    assert args[0] == ["clip.exe"]
    assert kwargs["input"] == "şifre".encode("utf-16")
    assert kwargs["input"][:2] in (b"\xff\xfe", b"\xfe\xff")


# ---------- --json / --csv ----------

def test_json(cli, capsys):
    assert cli("home", "--json") == 0
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data == [{
        "name": "HomeNetwork", "security": "WPA2-Personal", "password": "correct-horse-battery",
        "authentication": "WPA2PSK", "encryption": "AES", "enterprise": False, "weak": False,
    }]
    assert "plain text" in captured.err


def test_csv_file_has_bom_and_hidden_passwords(cli, tmp_path, capsys):
    out = tmp_path / "wifi.csv"
    assert cli("--csv", "--hide", "-o", str(out)) == 0
    raw = out.read_bytes()
    assert raw.startswith(b"\xef\xbb\xbf")
    rows = list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig"))))
    assert len(rows) == 6
    assert "correct-horse-battery" not in raw.decode("utf-8-sig")
    assert "plain text" not in capsys.readouterr().err


def test_output_needs_a_format(cli):
    with pytest.raises(SystemExit):
        cli("-o", "x.txt")


# ---------- QR ----------

@pytest.mark.parametrize(
    ("network", "expected"),
    [
        (wp.Network("Home", "WPA2PSK", "AES", "pass"), "WIFI:T:WPA;S:Home;P:pass;;"),
        (wp.Network('a;b,c:d\\e"f', "WPA3SAE", "AES", "x;y"), 'WIFI:T:WPA;S:a\\;b\\,c\\:d\\\\e\\"f;P:x\\;y;;'),
        (wp.Network("Cafe", "open", "none"), "WIFI:T:nopass;S:Cafe;;"),
        (wp.Network("Old", "shared", "WEP", "ABCDE"), "WIFI:T:WEP;S:Old;P:ABCDE;;"),
    ],
)
def test_wifi_qr_text(network, expected):
    assert wp.wifi_qr_text(network) == expected


def test_no_qr_for_enterprise():
    with pytest.raises(ValueError):
        wp.wifi_qr_text(wp.Network("Work", "WPA2", "AES"))


@pytest.mark.parametrize(("length", "version"), [(1, 1), (14, 1), (15, 2), (122, 7), (123, 8), (213, 10)])
def test_qr_version_grows_with_text(length, version):
    assert len(wp.qr_matrix("x" * length)) == version * 4 + 17


def test_qr_too_long():
    with pytest.raises(ValueError):
        wp.qr_matrix("x" * 214)


def test_qr_finder_patterns():
    m = wp.qr_matrix("hello")
    size = len(m)
    for x0, y0 in ((0, 0), (size - 7, 0), (0, size - 7)):
        assert all(m[y0][x0 + i] for i in range(7))  # top edge of each finder is dark
        assert not m[y0 + 1][x0 + 1] and m[y0 + 3][x0 + 3]  # light ring, dark centre


def test_qr_png_is_a_valid_png(tmp_path):
    path = tmp_path / "code.png"
    wp.qr_png(wp.qr_matrix("hello"), path, scale=2, border=1)
    data = path.read_bytes()
    assert data.startswith(b"\x89PNG\r\n\x1a\n")
    width = int.from_bytes(data[16:20], "big")
    assert width == (21 + 2) * 2


def test_qr_terminal_has_two_rows_per_line():
    text = wp.qr_terminal(wp.qr_matrix("hello"), border=2)
    assert len(text.splitlines()) == (21 + 4 + 1) // 2


@pytest.mark.parametrize("text", ["WIFI:T:WPA;S:Çay Ocağı ☕;P:çay\\;42;;", "x" * 100, "y" * 213])
def test_qr_decodes(tmp_path, text):
    cv2 = pytest.importorskip("cv2")
    path = tmp_path / "code.png"
    wp.qr_png(wp.qr_matrix(text), path)
    value, _, _ = cv2.QRCodeDetector().detectAndDecode(cv2.imread(str(path)))
    assert value == text


def test_qr_command(cli, tmp_path, capsys):
    path = tmp_path / "home.png"
    assert cli("--qr", "home", "-o", str(path)) == 0
    assert path.read_bytes().startswith(b"\x89PNG")
    assert cli("--qr", "Okul_Personel") == 1
    assert "QR code" in capsys.readouterr().err


# ---------- double-click detection ----------

def test_not_double_click_off_windows(monkeypatch):
    monkeypatch.setattr(wp.sys, "platform", "linux")
    assert wp.started_by_double_click() is False


# ---------- the window ----------

def test_both_languages_have_every_text():
    assert wp.WINDOW_TEXT["en"].keys() == wp.WINDOW_TEXT["tr"].keys()


@pytest.fixture
def window():
    tk = pytest.importorskip("tkinter")
    for attempt in range(5):  # creating Tk many times in one process fails now and then on Windows
        try:
            root = tk.Tk()
            break
        except tk.TclError:
            if attempt == 4:
                pytest.skip("no screen")
            time.sleep(0.2)
    root.withdraw()
    yield wp.Window(root, wp.read_profiles(FIXTURES), "en")
    root.destroy()


def pick(window, name):
    row = next(row for row, n in window.rows.items() if n.name == name)
    window.list.selection_set(row)
    window.root.update()


def test_window_hides_the_password_until_asked(window):
    pick(window, "HomeNetwork")
    assert "correct" not in window.password.get()
    assert not window.qr.find_all(), "the QR code contains the password too"
    window.toggle()
    assert window.password.get() == "correct-horse-battery"
    assert window.qr.find_all()
    pick(window, "Eski Modem")
    assert "ABCDE" not in window.password.get(), "the next network starts hidden"
    assert not window.qr.find_all()


def test_window_explains_networks_without_a_password(window):
    pick(window, "Okul_Personel")
    assert "own user name" in window.note.cget("text")
    assert "disabled" in window.copy_button.state()
    assert not window.qr.find_all()
    pick(window, "Kafe Misafir")
    assert window.note.cget("text") == "Open network, no password."
    assert window.qr.find_all(), "an open network's code has nothing to hide"


def test_window_search(window):
    pick(window, "HomeNetwork")
    window.toggle()
    window.query.set("HOME")
    window.root.update()
    assert [n.name for n in window.rows.values()] == ["HomeNetwork"]
    assert window.shown, "still the same network"
    window.query.set("zzz")
    window.root.update()
    assert window.rows == {} and window.current is None
    assert window.password.get() == ""


def test_window_option(cli, monkeypatch, capsys):
    monkeypatch.setattr(wp, "open_window", lambda: True)
    assert cli("--window") == 0
    monkeypatch.setattr(wp, "open_window", lambda: False)
    assert cli("--window") == 1
    assert "tkinter" in capsys.readouterr().err


def test_window_says_why_there_is_no_code(window):
    pick(window, "HomeNetwork")
    assert "press Show" in window.covered.cget("text") and window.covered.winfo_manager()
    window.toggle()
    assert not window.covered.winfo_manager(), "nothing may cover the code"
    pick(window, "Okul_Personel")
    assert window.covered.cget("text") == "No QR code for this network."
    window.query.set("zzz")
    window.root.update()
    assert window.nomatch.winfo_manager()


@pytest.mark.parametrize("dark", [True, False])
def test_colours_can_be_read(dark):
    def light(colour):
        parts = [int(colour[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        parts = [p / 12.92 if p <= 0.04045 else ((p + 0.055) / 1.055) ** 2.4 for p in parts]
        return 0.2126 * parts[0] + 0.7152 * parts[1] + 0.0722 * parts[2]

    def contrast(a, b):
        a, b = sorted((light(a), light(b)))
        return (b + 0.05) / (a + 0.05)
    c = wp.COLOURS["dark" if dark else "light"]
    for text, behind in (("text", "back"), ("text", "panel"), ("text", "button"), ("dim", "back"), ("dim", "panel"),
                         ("ink", "accent"),
                         ("text", "select"), ("dim", "button"), ("good", "panel"), ("warn", "panel"), ("warn", "select")):
        assert contrast(c[text], c[behind]) >= 4.5, (text, behind)
