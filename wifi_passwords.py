"""Show the Wi-Fi passwords saved on this Windows PC.

Uses `netsh wlan export profile key=clear`, which writes one XML file per
saved network. Parsing the XML (instead of the text output of
`netsh wlan show profile`) works on every Windows display language.
"""

from __future__ import annotations

import argparse
import base64
import csv
import io
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zlib
from dataclasses import dataclass, replace
from pathlib import Path

NS = {"w": "http://www.microsoft.com/networking/WLAN/profile/v1"}


# Values of <authentication> in a WLAN profile and how people know them.
SECURITY = {
    "open": "Open",
    "OWE": "Enhanced Open",
    "shared": "WEP",
    "WPAPSK": "WPA-Personal",
    "WPA2PSK": "WPA2-Personal",
    "WPA3SAE": "WPA3-Personal",
    "WPA": "WPA-Enterprise",
    "WPA2": "WPA2-Enterprise",
    "WPA3": "WPA3-Enterprise",
    "WPA3ENT": "WPA3-Enterprise",
    "WPA3ENT192": "WPA3-Enterprise 192-bit",
}
ENTERPRISE = {"WPA", "WPA2", "WPA3", "WPA3ENT", "WPA3ENT192"}


@dataclass(frozen=True)
class Network:
    name: str
    authentication: str = "open"
    encryption: str = "none"
    key: str = ""

    @property
    def enterprise(self) -> bool:
        """School and work networks (802.1X) sign in with a user name, not a shared password."""
        return self.authentication in ENTERPRISE

    @property
    def security(self) -> str:
        if self.authentication == "open" and self.encryption == "WEP":
            return "WEP"
        return SECURITY.get(self.authentication, self.authentication)

    @property
    def weak(self) -> bool:
        """Open, WEP and TKIP-only networks are easy to listen in on."""
        return self.authentication == "open" or self.encryption in ("WEP", "TKIP")

    @property
    def password_text(self) -> str:
        if self.key:
            return self.key
        if self.enterprise:
            return "(work/school network: signs in with a user name)"
        if self.authentication in ("open", "OWE"):
            return "(open network, no password)"
        return "(password not saved)"


def read_profile(xml_file: Path) -> Network:
    root = ET.parse(xml_file).getroot()
    return Network(
        name=root.findtext("w:name", default=xml_file.stem, namespaces=NS),
        authentication=root.findtext(".//w:authEncryption/w:authentication", default="open", namespaces=NS),
        encryption=root.findtext(".//w:authEncryption/w:encryption", default="none", namespaces=NS),
        key=root.findtext(".//w:sharedKey/w:keyMaterial", default="", namespaces=NS),
    )


def read_profiles(folder: Path) -> list[Network]:
    """Read every exported profile XML file in folder, sorted by network name."""
    return sorted((read_profile(f) for f in folder.glob("*.xml")), key=lambda n: n.name.casefold())


def format_table(networks: list[Network]) -> str:
    name_w = max(len("Network"), *(len(n.name) for n in networks))
    sec_w = max(len("Security"), *(len(n.security) + (2 if n.weak else 0) for n in networks))
    lines = [f"{'Network':<{name_w}} | {'Security':<{sec_w}} | Password", "-" * (name_w + sec_w + 30)]
    for n in networks:
        security = n.security + (" !" if n.weak else "")
        lines.append(f"{n.name:<{name_w}} | {security:<{sec_w}} | {n.password_text}")
    if any(n.weak for n in networks):
        lines.append("")
        lines.append("! weak security: anyone nearby can read the traffic or guess the key easily.")
    return "\n".join(lines)


FIELDS = ("name", "security", "password", "authentication", "encryption", "enterprise", "weak")


def as_records(networks: list[Network]) -> list[dict]:
    return [
        {
            "name": n.name,
            "security": n.security,
            "password": n.key,
            "authentication": n.authentication,
            "encryption": n.encryption,
            "enterprise": n.enterprise,
            "weak": n.weak,
        }
        for n in networks
    ]


def to_json(networks: list[Network]) -> str:
    return json.dumps(as_records(networks), ensure_ascii=False, indent=2) + "\n"


def to_csv(networks: list[Network]) -> str:
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=FIELDS, lineterminator="\n")
    writer.writeheader()
    writer.writerows(as_records(networks))
    return out.getvalue()


# ---------------------------------------------------------------------------
# A small QR code encoder (byte mode, error correction level M, versions 1-10)
# so the tool needs no extra packages. It follows ISO/IEC 18004; the layout
# and Reed-Solomon steps mirror Project Nayuki's reference implementation.
# Version 10-M holds 213 bytes, enough for any Wi-Fi name and password.
# ---------------------------------------------------------------------------

_ECC_PER_BLOCK_M = (None, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26)
_BLOCKS_M = (None, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5)
_FORMAT_M = 0  # format-information bits of level M


def _raw_modules(ver: int) -> int:
    result = (16 * ver + 128) * ver + 64
    if ver >= 2:
        align = ver // 7 + 2
        result -= (25 * align - 10) * align - 55
        if ver >= 7:
            result -= 36
    return result


def _data_codewords(ver: int) -> int:
    return _raw_modules(ver) // 8 - _ECC_PER_BLOCK_M[ver] * _BLOCKS_M[ver]


def _gf_mul(x: int, y: int) -> int:
    z = 0
    for i in reversed(range(8)):
        z = (z << 1) ^ ((z >> 7) * 0x11D)
        z ^= ((y >> i) & 1) * x
    return z


def _rs_divisor(degree: int) -> list[int]:
    result = [0] * (degree - 1) + [1]
    root = 1
    for _ in range(degree):
        for j in range(degree):
            result[j] = _gf_mul(result[j], root)
            if j + 1 < degree:
                result[j] ^= result[j + 1]
        root = _gf_mul(root, 0x02)
    return result


def _rs_remainder(data: list[int], divisor: list[int]) -> list[int]:
    result = [0] * len(divisor)
    for b in data:
        factor = b ^ result.pop(0)
        result.append(0)
        for i, coef in enumerate(divisor):
            result[i] ^= _gf_mul(coef, factor)
    return result


def _codewords(payload: bytes, ver: int) -> list[int]:
    capacity = _data_codewords(ver)
    bits: list[int] = []

    def put(value: int, length: int) -> None:
        bits.extend((value >> i) & 1 for i in reversed(range(length)))

    put(0b0100, 4)  # byte mode
    put(len(payload), 8 if ver < 10 else 16)
    for b in payload:
        put(b, 8)
    put(0, min(4, capacity * 8 - len(bits)))  # terminator
    put(0, -len(bits) % 8)
    data = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)]
    pad = 0xEC
    while len(data) < capacity:
        data.append(pad)
        pad ^= 0xEC ^ 0x11

    blocks_n, ecc_len = _BLOCKS_M[ver], _ECC_PER_BLOCK_M[ver]
    raw = _raw_modules(ver) // 8
    short_n = blocks_n - raw % blocks_n
    short_len = raw // blocks_n
    divisor = _rs_divisor(ecc_len)
    blocks, k = [], 0
    for i in range(blocks_n):
        dat = data[k:k + short_len - ecc_len + (0 if i < short_n else 1)]
        k += len(dat)
        ecc = _rs_remainder(dat, divisor)
        if i < short_n:
            dat.append(0)
        blocks.append(dat + ecc)
    result = []
    for i in range(len(blocks[0])):
        for j, blk in enumerate(blocks):
            if i != short_len - ecc_len or j >= short_n:
                result.append(blk[i])
    return result


def _alignment_positions(ver: int) -> list[int]:
    if ver == 1:
        return []
    align = ver // 7 + 2
    step = (ver * 8 + align * 3 + 5) // (align * 4 - 4) * 2
    size = ver * 4 + 17
    return [6] + sorted(size - 7 - i * step for i in range(align - 1))


def _penalty(m: list[list[bool]]) -> int:
    size = len(m)
    score = 0
    lines = [row for row in m] + [[m[y][x] for y in range(size)] for x in range(size)]
    finder = ([True, False, True, True, True, False, True, False, False, False, False],
              [False, False, False, False, True, False, True, True, True, False, True])
    for line in lines:
        run, prev = 0, None
        for v in line:
            if v == prev:
                run += 1
            else:
                if run >= 5:
                    score += run - 2
                run, prev = 1, v
        if run >= 5:
            score += run - 2
        for i in range(size - 10):
            if line[i:i + 11] in finder:
                score += 40
    for y in range(size - 1):
        for x in range(size - 1):
            if m[y][x] == m[y][x + 1] == m[y + 1][x] == m[y + 1][x + 1]:
                score += 3
    dark = sum(sum(row) for row in m)
    total = size * size
    score += ((abs(dark * 20 - total * 10) + total - 1) // total - 1) * 10
    return score


_MASKS = (
    lambda x, y: (x + y) % 2 == 0,
    lambda x, y: y % 2 == 0,
    lambda x, y: x % 3 == 0,
    lambda x, y: (x + y) % 3 == 0,
    lambda x, y: (x // 3 + y // 2) % 2 == 0,
    lambda x, y: x * y % 2 + x * y % 3 == 0,
    lambda x, y: (x * y % 2 + x * y % 3) % 2 == 0,
    lambda x, y: ((x + y) % 2 + x * y % 3) % 2 == 0,
)


def qr_matrix(text: str) -> list[list[bool]]:
    """Encode text as a QR code. True means a dark module."""
    payload = text.encode("utf-8")
    ver = next((v for v in range(1, 11) if len(payload) <= _data_codewords(v) - (2 if v < 10 else 3)), None)
    if ver is None:
        raise ValueError("text too long for a QR code of version 10")
    size = ver * 4 + 17
    mods = [[False] * size for _ in range(size)]
    func = [[False] * size for _ in range(size)]

    def setf(x: int, y: int, dark: bool) -> None:
        mods[y][x] = dark
        func[y][x] = True

    for i in range(size):
        setf(6, i, i % 2 == 0)
        setf(i, 6, i % 2 == 0)
    for cx, cy in ((3, 3), (size - 4, 3), (3, size - 4)):
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                x, y = cx + dx, cy + dy
                if 0 <= x < size and 0 <= y < size:
                    setf(x, y, max(abs(dx), abs(dy)) not in (2, 4))
    pos = _alignment_positions(ver)
    last = len(pos) - 1
    for i, ax in enumerate(pos):
        for j, ay in enumerate(pos):
            if (i, j) in ((0, 0), (0, last), (last, 0)):
                continue
            for dy in range(-2, 3):
                for dx in range(-2, 3):
                    setf(ax + dx, ay + dy, max(abs(dx), abs(dy)) != 1)

    def draw_format(mask_no: int) -> None:
        data = _FORMAT_M << 3 | mask_no
        rem = data
        for _ in range(10):
            rem = (rem << 1) ^ ((rem >> 9) * 0x537)
        bits = (data << 10 | rem) ^ 0x5412
        bit = [(bits >> i) & 1 == 1 for i in range(15)]
        for i in range(6):
            setf(8, i, bit[i])
        setf(8, 7, bit[6])
        setf(8, 8, bit[7])
        setf(7, 8, bit[8])
        for i in range(9, 15):
            setf(14 - i, 8, bit[i])
        for i in range(8):
            setf(size - 1 - i, 8, bit[i])
        for i in range(8, 15):
            setf(8, size - 15 + i, bit[i])
        setf(8, size - 8, True)

    draw_format(0)
    if ver >= 7:
        rem = ver
        for _ in range(12):
            rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
        bits = ver << 12 | rem
        for i in range(18):
            dark = (bits >> i) & 1 == 1
            a, b = size - 11 + i % 3, i // 3
            setf(a, b, dark)
            setf(b, a, dark)

    data = _codewords(payload, ver)
    i = 0
    right = size - 1
    while right >= 1:
        if right == 6:
            right = 5
        for vert in range(size):
            for j in range(2):
                x = right - j
                y = size - 1 - vert if ((right + 1) & 2) == 0 else vert
                if not func[y][x] and i < len(data) * 8:
                    mods[y][x] = (data[i >> 3] >> (7 - (i & 7))) & 1 == 1
                    i += 1
        right -= 2

    best = None
    for mask_no, rule in enumerate(_MASKS):
        trial = [[mods[y][x] ^ (not func[y][x] and rule(x, y)) for x in range(size)] for y in range(size)]
        saved = [row[:] for row in mods]
        mods[:] = trial
        draw_format(mask_no)
        score = _penalty(mods)
        if best is None or score < best[0]:
            best = (score, [row[:] for row in mods])
        mods[:] = saved
    return best[1]


def wifi_qr_text(network: Network) -> str:
    """The text phones read from a Wi-Fi QR code: WIFI:T:WPA;S:name;P:password;;"""
    def esc(value: str) -> str:
        return re.sub(r'([\\;,:"])', r"\\\1", value)

    if network.enterprise:
        raise ValueError("work/school networks cannot be joined with a QR code")
    if network.authentication in ("open", "OWE") and not network.key:
        return f"WIFI:T:nopass;S:{esc(network.name)};;"
    kind = "WEP" if network.security == "WEP" else "WPA"
    return f"WIFI:T:{kind};S:{esc(network.name)};P:{esc(network.key)};;"


def qr_terminal(matrix: list[list[bool]], border: int = 2) -> str:
    """Draw a QR code with block characters, two module rows per text line.

    Light modules are drawn as filled blocks, so the code reads correctly on
    the usual dark terminal background.
    """
    size = len(matrix)
    full = size + 2 * border

    def light(x: int, y: int) -> bool:
        x, y = x - border, y - border
        return not (0 <= x < size and 0 <= y < size and matrix[y][x])

    rows = []
    for y in range(0, full, 2):
        line = []
        for x in range(full):
            top = light(x, y)
            bottom = light(x, y + 1) if y + 1 < full else False
            line.append("\u2588" if top and bottom else "\u2580" if top else "\u2584" if bottom else " ")
        rows.append("".join(line))
    return "\n".join(rows)


def qr_png(matrix: list[list[bool]], path: Path, scale: int = 8, border: int = 4) -> None:
    """Save a QR code as a black-and-white PNG using only the standard library."""
    size = len(matrix)
    full = (size + 2 * border) * scale
    raw = bytearray()
    for py in range(full):
        raw.append(0)  # filter: none
        my = py // scale - border
        for px in range(full):
            mx = px // scale - border
            dark = 0 <= mx < size and 0 <= my < size and matrix[my][mx]
            raw.append(0 if dark else 255)

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", full, full, 8, 0, 0, 0, 0))
    png += chunk(b"IDAT", zlib.compress(bytes(raw), 9)) + chunk(b"IEND", b"")
    path.write_bytes(png)


def export_profiles(folder: Path) -> None:
    subprocess.run(
        ["netsh", "wlan", "export", "profile", "key=clear", f"folder={folder}"],
        check=True,
        capture_output=True,
    )


class ExportError(Exception):
    pass


def load_networks() -> list[Network]:
    """Export the saved profiles and read them.

    The exported files contain passwords in clear text, so they live in a
    temporary folder that is deleted as soon as we have read them.
    """
    with tempfile.TemporaryDirectory() as tmp:
        try:
            export_profiles(Path(tmp))
        except (subprocess.CalledProcessError, OSError) as e:
            raise ExportError("Could not read Wi-Fi profiles. Is the WLAN service running?") from e
        return read_profiles(Path(tmp))


def matching(networks: list[Network], text: str | None) -> list[Network]:
    """Networks whose name contains text (any case)."""
    if not text:
        return networks
    needle = text.casefold()
    return [n for n in networks if needle in n.name.casefold()]


def mask(network: Network) -> Network:
    """Hide the password but keep the explanation for networks without one."""
    return replace(network, key="\u2022" * 8) if network.key else network


class Ambiguous(Exception):
    pass


def select_one(networks: list[Network], name: str | None) -> Network:
    """The one network meant by name: an exact (any case) match wins over a partial one."""
    if not name:
        raise Ambiguous("Give the network's name, for example: wifi_passwords.py --copy \"Home WiFi\"")
    exact = [n for n in networks if n.name.casefold() == name.casefold()]
    found = exact or matching(networks, name)
    if len(found) == 1:
        return found[0]
    if not found:
        raise Ambiguous(f"No saved Wi-Fi network matches \"{name}\".")
    names = ", ".join(f'"{n.name}"' for n in found)
    raise Ambiguous(f"Several networks match \"{name}\": {names}. Write the full name.")


def copy_to_clipboard(text: str) -> None:
    """Put text on the Windows clipboard with the built-in clip.exe.

    clip.exe reads UTF-16 with a byte order mark as Unicode, so passwords
    with Turkish letters or emoji arrive intact.
    """
    subprocess.run(["clip.exe"], input=text.encode("utf-16"), check=True)


# ---------------------------------------------------------------------------
# The window (--window, or a double-click on the file)
# ---------------------------------------------------------------------------

WINDOW_TEXT = {
    "en": {
        "title": "Wi-Fi passwords", "search": "Search", "network": "Network", "security": "Security",
        "password": "Password", "show": "Show", "hide": "Hide", "copy": "Copy password",
        "copied": "Copied. Paste it with Ctrl+V.",
        "pick": "Pick a network on the left.", "none": "No saved Wi-Fi networks found.",
        "scan": "Scan with a phone camera to join.", "open": "Open network, no password.",
        "enterprise": "Work or school network: you sign in with your own user name, so there is no shared password.",
        "missing": "The password is not saved on this PC.", "weak_tag": "weak", "nocode": "No QR code for this network.",
        "covered": "The password and its QR code\nappear when you press Show.", "nomatch": "No network with this name.",
        "weak": "Weak security: others nearby can listen in easily.",
        "error": "Could not read the Wi-Fi networks. Is Wi-Fi turned on in Windows?",
    },
    "tr": {
        "title": "Wi-Fi şifreleri", "search": "Ara", "network": "Ağ", "security": "Güvenlik",
        "password": "Şifre", "show": "Göster", "hide": "Gizle", "copy": "Şifreyi kopyala",
        "copied": "Kopyalandı. Ctrl+V ile yapıştır.",
        "pick": "Soldan bir ağ seç.", "none": "Kayıtlı Wi-Fi ağı bulunamadı.",
        "scan": "Bağlanmak için telefon kamerasıyla okut.", "open": "Açık ağ, şifresi yok.",
        "enterprise": "İş ya da okul ağı: kendi kullanıcı adınla girilir, ortak bir şifresi yok.",
        "missing": "Şifre bu bilgisayarda kayıtlı değil.", "weak_tag": "zayıf", "nocode": "Bu ağın QR kodu yok.",
        "covered": "Göster'e basınca şifre\nve QR kodu görünür.", "nomatch": "Bu adda bir ağ yok.",
        "weak": "Güvenliği zayıf: yakındaki biri ağı kolayca dinleyebilir.",
        "error": "Wi-Fi ağları okunamadı. Windows'ta Wi-Fi açık mı?",
    },
}


# The picture in the title bar, 48 pixels
ICON = (
    "iVBORw0KGgoAAAANSUhEUgAAADAAAAAwCAMAAABg3Am1AAAAYFBMVEVwranM4uAKa2aHuracxsOUwr4A/wA8kIkgf3gQdm4AqlUAPz8Afz8Pdm4AAAD7"
    "/f0NdW4BbWUEfXpMmZPW5+YAVVUA//+31tMng3wQgHcOd24zioQOdm4Odm4Odm+lzMkRYbNaAAAAIHRSTlP//w3///8B//9fAwQE/gD/L/8J//8DAf//"
    "/3D/i86y/1dwB3AAAAGUSURBVHja3ZbddoMgDIBjrev+QBOcomB9/7dcIrWrnSJe7GY5x6olX0gIkoAO8kKkI9JQc3uCcPvii6pNoZvKHSB96q8qIkNP"
    "uvkBGt2rXenZ7xvwTn5fX3VXkkBAnPOdSiIkDuCfN5UmXc/K0OiTShbSBJQS8Cx+AoZ0YCCO4YBH4hPo6ghQ/VsAcXmPA4gWzm1dlnV2BqtwFzBt+SCt"
    "WSLPAF4W6iKZwQgAs1rNMj/n28AYbBbGyps1eYDaLSCbhoHjnkXB9F+9CqCZrFkU21AUIPNgmPUex3IGdiDnEXeevR8vjMDWDGw4F0v54xoVMnNut4KW"
    "1D6ta7ZM+K/EYVioEYyB4NkYTZxCmWC0YpQvQdo4oFxdwl2FA67d/m7Fn52K6d+DMYc+ICfb2xwAwh5KB1zIgcE/A0K66w2X1o7KVyYyuw5sHMbOrR7G"
    "n/r4cd9oOnKOkZSsvktT77yULCmK18SieJqKIrcFlEKwvg5lV+p1QuD+Y+oFQuvAkftoqRt8pUPvkNic0FNzwtrR7udh/Bs4yX25MWtF8QAAAABJRU5E"
    "rkJggg=="
)

COLOURS = {
    "dark": {
        "back": "#0f1a1c", "panel": "#172427", "line": "#2a3b3f", "text": "#ecf3f3", "dim": "#9fb2b5", "button": "#213236",
        "hover": "#2a3f44", "press": "#1b2a2e", "accent": "#35c9b5", "accent_hover": "#5bdccb", "accent_press": "#27ab99",
        "ink": "#04211d", "off": "#1a292c", "off_text": "#64797c", "ring": "#9af0e4", "thumb": "#3e5458", "select": "#1f4a49",
        "good": "#5bdccb", "warn": "#f5b95f",
    },
    "light": {
        "back": "#edf3f3", "panel": "#ffffff", "line": "#cfdcdc", "text": "#132224", "dim": "#516467", "button": "#f4f8f8",
        "hover": "#e2ecec", "press": "#d2e0e0", "accent": "#0f766e", "accent_hover": "#138f85", "accent_press": "#0b5e57",
        "ink": "#ffffff", "off": "#e6ecec", "off_text": "#88999b", "ring": "#0f766e", "thumb": "#b9c9ca", "select": "#cdeae6",
        "good": "#0f766e", "warn": "#8a5200",
    },
}


def window_language() -> str:
    """Turkish on a Turkish Windows, otherwise English."""
    if sys.platform != "win32":
        return "en"
    import ctypes
    return "tr" if ctypes.windll.kernel32.GetUserDefaultUILanguage() & 0x3FF == 0x1F else "en"


def rounded_png(size: int, radius: float, fill: str, border: str | None = None, width: float = 0) -> bytes:
    """A square PNG with smooth round corners; tkinter itself only draws jagged ones. Stretched by its middle."""
    colours = [bytes.fromhex(c[1:]) if c else b"\0\0\0" for c in (fill, border)]

    def inside(x: float, y: float, inset: float) -> bool:
        r = max(radius - inset, 0)
        dx = max(inset + r - x, x - (size - inset - r), 0)
        dy = max(inset + r - y, y - (size - inset - r), 0)
        return dx * dx + dy * dy <= r * r and inset <= x <= size - inset and inset <= y <= size - inset

    steps = [(i + 0.5) / 4 for i in range(4)]
    raw = bytearray()
    for y in range(size):
        raw.append(0)
        for x in range(size):
            points = [(x + a, y + b) for a in steps for b in steps]
            outer = sum(inside(px, py, 0) for px, py in points)
            inner = sum(inside(px, py, width) for px, py in points) if border else outer
            mix = inner / outer if outer else 0
            raw += bytes(round(a * mix + b * (1 - mix)) for a, b in zip(colours[0], colours[1]))
            raw.append(round(outer * 255 / 16))

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(bytes(raw))) + chunk(b"IEND", b""))


def dark_mode() -> bool:
    """The light or dark choice made in the Windows settings; light elsewhere."""
    if sys.platform != "win32":
        return False
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize") as key:
            return winreg.QueryValueEx(key, "AppsUseLightTheme")[0] == 0
    except OSError:
        return False


class Skin:
    """Colours, fonts and rounded shapes for the standard ttk widgets, sharp at every screen scale."""

    def __init__(self, root, dark: bool) -> None:
        import tkinter as tk
        from tkinter import font, ttk

        self.tk, self.root, self.dark = tk, root, dark
        self.c = c = COLOURS["dark" if dark else "light"]
        self.scale = max(root.winfo_fpixels("1i") / 96, 1)
        self.images: list = []  # tkinter forgets pictures nobody holds on to
        families = set(font.families(root))

        def pick(standard: str, *wanted: str) -> str:
            return next((f for f in wanted if f in families), font.Font(root, name=standard, exists=True).actual("family"))
        self.ui = pick("TkDefaultFont", "Segoe UI Variable Text", "Segoe UI")
        self.mono = pick("TkFixedFont", "Cascadia Mono", "Consolas")
        root.configure(background=c["back"])
        self.images.append(tk.PhotoImage(master=root, data=ICON))
        root.iconphoto(True, self.images[0])
        s = self.style = ttk.Style(root)
        s.theme_use("clam")
        s.configure(".", background=c["back"], foreground=c["text"], font=(self.ui, 10), borderwidth=0,
                    focuscolor=c["back"])
        s.configure("Dim.TLabel", foreground=c["dim"])
        s.configure("Head.TLabel", font=(self.ui, 10, "bold"))

        self.face("Panel", 12, (c["panel"], c["line"]))
        s.layout("Panel.TFrame", [("Panel.face", {"sticky": "nswe"})])
        for name in ("Panel.TLabel", "PanelDim.TLabel", "PanelTitle.TLabel"):
            s.configure(name, background=c["panel"])
        s.configure("Inner.TFrame", background=c["panel"])
        s.configure("PanelDim.TLabel", foreground=c["dim"])
        s.configure("PanelTitle.TLabel", font=(self.ui, 15, "bold"))

        self.button("TButton", (c["button"], c["line"]), (c["hover"], c["line"]), (c["press"], c["line"]), c["text"])
        self.button("Accent.TButton", (c["accent"], None), (c["accent_hover"], None), (c["accent_press"], None),
                    c["ink"], "bold")

        # The bar at the edge of a list: only a thumb, no arrows
        self.face("Thin.Vertical.Scrollbar.trough", 1, (c["panel"], None))
        self.face("Thin.Vertical.Scrollbar.thumb", 3, (c["thumb"], None), active=(c["dim"], None), size=6)
        s.layout("Thin.Vertical.TScrollbar", [("Thin.Vertical.Scrollbar.trough", {"sticky": "ns", "children": [
            ("Thin.Vertical.Scrollbar.thumb", {"expand": "1", "sticky": "nswe"})]})])
        self._title_bar()

    def px(self, n: float) -> int:
        return round(n * self.scale)

    def image(self, radius: float, look: tuple, size: int = 0, line: float = 1):
        r = self.px(radius)
        png = rounded_png(self.px(size) if size else 2 * r + 4, r, look[0], look[1], max(self.px(line), 1))
        self.images.append(self.tk.PhotoImage(master=self.root, data=base64.b64encode(png)))
        return self.images[-1]

    def face(self, name: str, radius: float, look: tuple, size: int = 0, **states) -> None:
        """A stretchable background for a widget; states such as active=(fill, border) change its look."""
        element = name if "." in name else name + ".face"
        order = [k for k in ("disabled", "pressed", "selected", "focus", "active") if k in states]
        extra = [(k, self.image(radius, states[k], size, 2 if k == "focus" else 1)) for k in order]
        self.style.element_create(element, "image", self.image(radius, look, size), *extra,
                                  border=self.px(radius) + 1 if not size else self.px(size) // 2, sticky="nswe")

    def button(self, style: str, normal: tuple, hover: tuple, press: tuple, ink: str, weight: str = "normal") -> None:
        c, name = self.c, style.replace(".", "")
        self.face(name, 8, normal, active=hover, pressed=press, disabled=(c["off"], None), focus=(normal[0], c["ring"]))
        self.style.layout(style, [(name + ".face", {"sticky": "nswe", "children": [
            ("Button.padding", {"sticky": "nswe", "children": [("Button.label", {"sticky": "nswe"})]})]})])
        self.style.configure(style, foreground=ink, padding=(self.px(14), self.px(7)), anchor="center",
                             font=(self.ui, 10, weight))
        self.style.map(style, foreground=[("disabled", c["off_text"])], background=[])

    def bar(self, box, widget) -> None:
        """A thin scrollbar on top of the widget's right edge, there only when there is something to scroll."""
        from tkinter import ttk
        bar = ttk.Scrollbar(box, orient="vertical", style="Thin.Vertical.TScrollbar", command=widget.yview)

        def moved(first: str, last: str) -> None:
            bar.set(first, last)
            if float(first) <= 0 and float(last) >= 1:
                bar.place_forget()
            else:
                bar.place(relx=1, rely=0, relheight=1, anchor="ne", width=self.px(6))
        widget.configure(yscrollcommand=moved)

    def _title_bar(self) -> None:
        if sys.platform != "win32" or not self.dark:
            return
        import ctypes
        self.root.update_idletasks()
        window = ctypes.windll.user32.GetParent(self.root.winfo_id())
        ctypes.windll.dwmapi.DwmSetWindowAttribute(window, 20, ctypes.byref(ctypes.c_int(1)), 4)  # dark title bar


class Window:
    """Networks on the left, one network's password and QR code on the right.

    Passwords and the QR code stay hidden until the user presses Show, and are
    hidden again when another network is picked.
    """

    QR_SIZE = 240

    def __init__(self, root, networks: list[Network], language: str, dark: bool | None = None) -> None:
        import tkinter as tk
        from tkinter import ttk

        self.root, self.networks, self.text = root, networks, WINDOW_TEXT[language]
        self.current: Network | None = None
        self.shown = False
        self.skin = skin = Skin(root, dark_mode() if dark is None else dark)
        px, c, style = skin.px, skin.c, skin.style
        self.qr_size = px(self.QR_SIZE)
        root.title(self.text["title"])
        root.minsize(px(700), px(540))
        frame = ttk.Frame(root, padding=px(20))
        frame.pack(fill="both", expand=True)
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(1, weight=1)

        skin.face("Field", 8, (c["panel"], c["line"]), focus=(c["panel"], c["accent"]))
        skin.face("Key", 8, (c["button"], c["line"]), focus=(c["button"], c["accent"]))
        style.configure("Side.TButton", background=c["panel"])  # the corners show what is behind the button
        style.configure("Side.Accent.TButton", background=c["panel"])
        for name in ("Field", "Key"):
            style.layout(name + ".TEntry", [(name + ".face", {"sticky": "nswe", "children": [
                ("Entry.padding", {"sticky": "nswe", "children": [("Entry.textarea", {"sticky": "nswe"})]})]})])
            style.map(name + ".TEntry", background=[], foreground=[])
            style.configure(name + ".TEntry", padding=(px(12), px(8)), background=c["back" if name == "Field" else "panel"],
                            foreground=c["text"], insertcolor=c["text"],
                            insertwidth=px(2), selectbackground=c["select"], selectforeground=c["text"])

        self.query = tk.StringVar()
        self.query.trace_add("write", lambda *_: self.fill())
        search = ttk.Entry(frame, textvariable=self.query, style="Field.TEntry", font=(skin.ui, 10))
        search.grid(row=0, column=0, sticky="ew", pady=(0, px(12)))
        self.search_hint = ttk.Label(search, text=self.text["search"], style="PanelDim.TLabel", cursor="xterm")
        self.search_hint.bind("<Button-1>", lambda _e: search.focus_set())

        style.layout("Nets.Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
        style.layout("Nets.Treeview.Item", [("Treeitem.padding", {"sticky": "nswe", "children": [
            ("Treeitem.text", {"sticky": "nswe"})]})])
        style.configure("Nets.Treeview.Item", padding=(px(12), 0))
        style.configure("Nets.Treeview", background=c["panel"], fieldbackground=c["panel"], foreground=c["text"],
                        rowheight=px(40), font=(skin.ui, 10))
        style.map("Nets.Treeview", background=[("selected", c["select"])], foreground=[("selected", c["text"])])
        box = ttk.Frame(frame, style="Panel.TFrame", padding=(px(6), px(8)))
        box.grid(row=1, column=0, sticky="nsew")
        self.list = ttk.Treeview(box, columns=("security",), selectmode="browse", show="tree", style="Nets.Treeview")
        self.list.column("#0", width=px(190))
        self.list.column("security", width=px(165), stretch=False)
        self.list.tag_configure("weak", foreground=c["warn"])
        self.list.pack(fill="both", expand=True)
        skin.bar(box, self.list)
        self.list.bind("<<TreeviewSelect>>", self._picked)
        self.nomatch = ttk.Label(box, text=self.text["nomatch"], style="PanelDim.TLabel")

        side = ttk.Frame(frame, style="Panel.TFrame", padding=px(20))
        side.grid(row=0, column=1, rowspan=2, sticky="nsew", padx=(px(16), 0))
        wrap = self.qr_size
        self.name = ttk.Label(side, wraplength=wrap, style="PanelTitle.TLabel")
        self.name.pack(anchor="w")
        self.security = ttk.Label(side, style="PanelDim.TLabel")
        self.security.pack(anchor="w", pady=(px(2), px(12)))
        self.password = ttk.Entry(side, state="readonly", font=(skin.mono, 11), style="Key.TEntry")
        self.password.pack(fill="x")
        buttons = ttk.Frame(side, style="Inner.TFrame")
        buttons.pack(fill="x", pady=(px(10), px(16)))
        self.show_button = ttk.Button(buttons, command=self.toggle, style="Side.TButton")
        self.show_button.pack(side="left", padx=(0, px(8)))
        self.copy_button = ttk.Button(buttons, text=self.text["copy"], command=self.copy,
                                      style="Side.Accent.TButton")
        self.copy_button.pack(side="left", fill="x", expand=True)
        self.qr = tk.Canvas(side, width=wrap, height=wrap, highlightthickness=0)
        self.qr.pack()
        self.covered = ttk.Label(self.qr, style="PanelDim.TLabel", background=c["button"], justify="center",
                                 wraplength=wrap - px(30))
        self.note = ttk.Label(side, wraplength=wrap, style="PanelDim.TLabel")
        self.note.pack(anchor="w", pady=(px(12), 0))
        self.fill()
        search.focus_set()

    def fill(self) -> None:
        """List the networks that match the search box; keep the picked one if it is still there."""
        self.rows = {str(i): n for i, n in enumerate(self.networks) if n in matching(self.networks, self.query.get().strip())}
        self.list.delete(*self.list.get_children())
        for row, n in self.rows.items():
            security = f"{n.security} ({self.text['weak_tag']})" if n.weak else n.security
            self.list.insert("", "end", iid=row, text=n.name, values=(security,), tags=("weak",) if n.weak else ())
        if self.query.get():
            self.search_hint.place_forget()
        else:
            self.search_hint.place(x=self.skin.px(16), rely=0.5, anchor="w")
        if self.rows or not self.networks:
            self.nomatch.place_forget()
        else:
            self.nomatch.place(relx=0.5, rely=0.5, anchor="center")
        keep = next((row for row, n in self.rows.items() if n is self.current), None)
        if keep is None:
            self.pick(None)
        else:
            self.list.selection_set(keep)

    def _picked(self, _event=None) -> None:
        chosen = self.list.selection()
        network = self.rows.get(chosen[0]) if chosen else None
        if network is not self.current:
            self.pick(network)

    def pick(self, network: Network | None) -> None:
        self.current, self.shown = network, False
        self.refresh()

    def toggle(self) -> None:
        self.shown = not self.shown
        self.refresh()

    def refresh(self) -> None:
        n = self.current
        self.name.configure(text=n.name if n else self.text["title"])
        self.security.configure(text=n.security if n else "")
        key = n.key if n else ""
        self.password.configure(state="normal")
        self.password.delete(0, "end")
        self.password.insert(0, key if self.shown else "\u2022" * 10 if key else "")
        self.password.configure(state="readonly")
        self.show_button.configure(text=self.text["hide" if self.shown else "show"])
        for button in (self.show_button, self.copy_button):
            button.state(["!disabled" if key else "disabled"])
        self.qr.delete("all")
        joinable = n is not None and not n.enterprise and (key or n.authentication in ("open", "OWE"))
        if joinable and (self.shown or not key):
            self.draw(qr_matrix(wifi_qr_text(n)))
        drawn = bool(self.qr.find_all())
        self.qr.configure(background="white" if drawn else self.skin.c["button"])
        if n is None:
            note = "" if self.networks else "none"
        elif n.enterprise:
            note = "enterprise"
        elif not key:
            note = "open" if joinable else "missing"
        else:
            note = "scan" if self.shown else "weak" if n.weak else ""
        self.note.configure(text=self.text[note] if note else "", foreground=self.skin.c["warn" if note == "weak" else "dim"])
        if drawn:
            self.covered.place_forget()
        else:  # say in the empty square why there is no code
            why = "covered" if key and joinable else "nocode" if n else "pick" if self.networks else "nocode"
            self.covered.configure(text=self.text[why])
            self.covered.place(relx=0.5, rely=0.5, anchor="center")

    def draw(self, matrix: list[list[bool]]) -> None:
        full = len(matrix) + 8  # four light modules on every side, as phones expect
        scale = self.qr_size // full
        offset = (self.qr_size - full * scale) // 2 + 4 * scale
        for y, row in enumerate(matrix):
            for x, dark in enumerate(row):
                if dark:
                    left, top = offset + x * scale, offset + y * scale
                    self.qr.create_rectangle(left, top, left + scale, top + scale, fill="black", width=0)

    def copy(self) -> None:
        if self.current and self.current.key:
            self.root.clipboard_clear()
            self.root.clipboard_append(self.current.key)
            self.note.configure(text=self.text["copied"], foreground=self.skin.c["good"])


def open_window() -> bool:
    """Show the window until it is closed. False when it cannot be shown (Python without tkinter)."""
    try:
        import ctypes
        import tkinter as tk
        from tkinter import messagebox
        ctypes.windll.shcore.SetProcessDpiAwareness(1)  # sharp text on scaled screens
        root = tk.Tk()
    except Exception:
        return False
    language = window_language()
    try:
        networks = load_networks()
    except ExportError:
        root.withdraw()
        messagebox.showerror(WINDOW_TEXT[language]["title"], WINDOW_TEXT[language]["error"])
        root.destroy()
        return True
    root.withdraw()  # shown when it is complete, so it does not flash up unstyled
    window = Window(root, networks, language)
    root.geometry(f"{window.skin.px(820)}x{window.skin.px(560)}")
    root.deiconify()
    root.mainloop()
    return True


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Show the Wi-Fi passwords saved on this Windows PC. Only networks this PC has joined are listed.")
    parser.add_argument("name", nargs="?", help="only show networks whose name contains this text")
    parser.add_argument("--hide", action="store_true", help="list the networks but hide the passwords (for screen sharing)")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--copy", action="store_true",
                        help="copy the named network's password to the clipboard without showing it")
    action.add_argument("--qr", action="store_true",
                        help="show a QR code for the named network; a phone camera joins the network by scanning it")
    action.add_argument("--window", action="store_true", help="open a window instead (also opens with a double-click)")
    action.add_argument("--json", action="store_true", help="print the list as JSON")
    action.add_argument("--csv", action="store_true", help="print the list as CSV (opens in Excel)")
    parser.add_argument("-o", "--output", type=Path,
                        help="with --json or --csv, save to this file (UTF-8) instead of printing; "
                             "with --qr, save the code as a PNG image")
    return parser


def main(argv: list[str] | None = None) -> int:
    # A network name with an emoji must not crash the tool when the output goes
    # to a file or pipe in a legacy code page; unknown characters become \uXXXX.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.output and not (args.json or args.csv or args.qr):
        parser.error("-o/--output needs --json, --csv or --qr")
    if sys.platform != "win32":
        print("This tool only works on Windows.", file=sys.stderr)
        return 1
    if args.window:
        if open_window():
            return 0
        print("The window could not be opened: this Python has no tkinter.", file=sys.stderr)
        return 1

    try:
        networks = matching(load_networks(), args.name)
    except ExportError as e:
        print(e, file=sys.stderr)
        return 1

    if args.qr:
        try:
            network = select_one(networks, args.name)
            matrix = qr_matrix(wifi_qr_text(network))
        except (Ambiguous, ValueError) as e:
            print(e, file=sys.stderr)
            return 1
        if args.output:
            qr_png(matrix, args.output)
            print(f"Saved the QR code for \"{network.name}\" to {args.output}")
        else:
            print(qr_terminal(matrix))
            print(f"\nScan with a phone camera to join \"{network.name}\".")
        return 0

    if args.copy:
        try:
            network = select_one(networks, args.name)
        except Ambiguous as e:
            print(e, file=sys.stderr)
            return 1
        if not network.key:
            print(f"\"{network.name}\" has no password to copy {network.password_text}.", file=sys.stderr)
            return 1
        try:
            copy_to_clipboard(network.key)
        except (subprocess.CalledProcessError, OSError):
            print("Could not reach the clipboard.", file=sys.stderr)
            return 1
        print(f"The password of \"{network.name}\" is on the clipboard. Paste it with Ctrl+V.")
        return 0

    if args.json or args.csv:
        if args.hide:
            networks = [mask(n) for n in networks]
        text = to_json(networks) if args.json else to_csv(networks)
        if args.output:
            # Excel recognises UTF-8 CSV files only with a byte order mark.
            # open() rather than Path.write_text: its newline argument needs Python 3.10.
            with open(args.output, "w", encoding="utf-8-sig" if args.csv else "utf-8", newline="") as f:
                f.write(text)
            print(f"Saved {len(networks)} networks to {args.output}")
        else:
            sys.stdout.write(text)
        if not args.hide:
            print("Note: this contains Wi-Fi passwords in plain text. Keep it private.", file=sys.stderr)
        return 0

    if not networks:
        print(f"No saved Wi-Fi network matches \"{args.name}\"." if args.name else "No saved Wi-Fi networks found.")
        return 0
    if args.hide:
        networks = [mask(n) for n in networks]
    print(format_table(networks))
    return 0


PYTHON_EXES = {"py.exe", "pyw.exe", "python.exe", "pythonw.exe", "python3.exe"}


def _process_name(kernel32, pid: int) -> str:
    from ctypes import byref, create_unicode_buffer, wintypes

    handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return ""
    try:
        size = wintypes.DWORD(1024)
        path = create_unicode_buffer(size.value)
        if not kernel32.QueryFullProcessImageNameW(handle, 0, path, byref(size)):
            return ""
        return Path(path.value).name.lower()
    finally:
        kernel32.CloseHandle(handle)


def started_by_double_click() -> bool:
    """True when Windows opened a console just for this script (double-click in Explorer).

    Such a console closes as soon as the script ends, so we wait for Enter.
    Started from cmd, PowerShell or Windows Terminal, the shell shares the
    console and we must not wait. A double-click console holds only Python
    itself, possibly with the py.exe launcher or a virtual-environment
    python.exe in front of it.
    """
    if sys.platform != "win32":
        return False
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        pids = (wintypes.DWORD * 16)()
        count = kernel32.GetConsoleProcessList(pids, len(pids))
        if not 1 <= count <= len(pids):
            return False
        others = [pid for pid in pids[:count] if pid != os.getpid()]
        return all(_process_name(kernel32, pid) in PYTHON_EXES for pid in others)
    except (OSError, AttributeError):
        return False


def run() -> None:
    """Entry point for the script and the installed wifi-passwords command."""
    double_click = started_by_double_click()
    if double_click and len(sys.argv) == 1:
        import ctypes
        console = ctypes.windll.kernel32.GetConsoleWindow()
        ctypes.windll.user32.ShowWindow(console, 0)  # the window is enough, hide the empty console
        if open_window():
            sys.exit(0)
        ctypes.windll.user32.ShowWindow(console, 5)
    code = main()
    if double_click:
        input("\nPress Enter to close...")
    sys.exit(code)


if __name__ == "__main__":
    run()
