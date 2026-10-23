"""Render docs/assets/demo.gif: a terminal where someone types a `footprint person` command,
the summary panel and the first sections appear, then a `footprint company` command and the
DNS, subdomains and hosts sections. Every frame is drawn from footprint's real output on the
bundled made-up person and company, so nothing in it is real.

    uv run --with pillow python docs/make_gif.py [docs/assets/demo.gif]

Pillow is not a dependency of footprint, hence --with. Needs a monospace TTF: Cascadia Mono
or Consolas on Windows; falls back to DejaVu Sans Mono.
"""

from __future__ import annotations

import re
import sys
from importlib import resources
from io import StringIO
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont
from rich.console import Console

from footprint.findings import Result
from footprint.output import render

COLS = 100
FONT_SIZE = 14
LINE_H = 18
PAD_X, PAD_Y, BAR_H = 18, 14, 34
ROWS = 36  # lines visible at once; older lines scroll off the top like a real terminal
BG, BAR, TEXT, DIM = (10, 9, 8), (24, 21, 16), (232, 226, 214), (140, 133, 120)
ACC = (245, 184, 65)
PALETTE = {
    30: (60, 58, 54), 31: (255, 107, 107), 32: (95, 242, 138), 33: ACC, 34: (130, 170, 255), 35: (199, 146, 234), 36: (127, 215, 255), 37: TEXT,
    90: DIM, 91: (255, 130, 130), 92: (110, 230, 180), 93: (250, 210, 110), 94: (150, 185, 255), 95: (215, 170, 245), 96: (160, 225, 255), 97: (245, 242, 236),
}
SGR = re.compile(r"\x1b\[([0-9;]*)m")
Row = list[tuple[str, tuple[int, int, int], bool]]


def font(bold: bool = False) -> ImageFont.FreeTypeFont:
    candidates = [
        ("C:/Windows/Fonts/CascadiaMono.ttf", "C:/Windows/Fonts/CascadiaMono.ttf"),
        ("C:/Windows/Fonts/consola.ttf", "C:/Windows/Fonts/consolab.ttf"),
        ("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"),
        ("/System/Library/Fonts/Menlo.ttc", "/System/Library/Fonts/Menlo.ttc"),
    ]
    for regular, heavy in candidates:
        p = heavy if bold else regular
        if Path(p).exists():
            f = ImageFont.truetype(p, FONT_SIZE)
            if bold and "Cascadia" in p:
                try:
                    f.set_variation_by_name("Bold")
                except Exception:  # noqa: BLE001
                    pass
            return f
    return ImageFont.load_default()


FONT, FONT_B = font(), font(bold=True)
CHAR_W = FONT.getlength("M")


def ansi_rows(which: str) -> list[Row]:
    """Render a bundled demo with rich and turn its SGR codes into styled rows."""
    text = resources.files("footprint.data").joinpath(f"demo-{which}.json").read_text(encoding="utf-8")
    console = Console(record=True, width=COLS, color_system="standard", force_terminal=True, file=StringIO())
    render(console, Result.from_json(text))
    rows: list[Row] = []
    for line in console.export_text(styles=True).split("\n"):
        segs: Row = []
        color, bold, pos = TEXT, False, 0
        for m in SGR.finditer(line):
            if m.start() > pos:
                segs.append((line[pos : m.start()], color, bold))
            for code in (m.group(1) or "0").split(";"):
                c = int(code or 0)
                if c == 0:
                    color, bold = TEXT, False
                elif c == 1:
                    bold = True
                elif c == 2:
                    color = DIM
                elif c == 39:
                    color = TEXT
                elif c in PALETTE:
                    color = PALETTE[c]
            pos = m.end()
        if pos < len(line):
            segs.append((line[pos:], color, bold))
        rows.append(segs)
    return rows


def plain(row: Row) -> str:
    return "".join(t for t, _, _ in row)


def section(rows: list[Row], title: str) -> tuple[int, int]:
    """Start and end of the block that begins with ` title` (blocks are separated by blank lines)."""
    start = next(i for i, r in enumerate(rows) if plain(r).startswith(" " + title))
    end = next((i for i in range(start, len(rows)) if plain(rows[i]).strip() == ""), len(rows))
    return start, end


def draw_frame(rows: list[Row], title: str) -> Image.Image:
    w = int(PAD_X * 2 + CHAR_W * COLS)
    h = BAR_H + PAD_Y * 2 + LINE_H * ROWS
    img = Image.new("RGB", (w, h), BG)
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, w, BAR_H], fill=BAR)
    for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        d.ellipse([14 + i * 20, 11, 26 + i * 20, 23], fill=c)
    d.text((w / 2 - FONT.getlength(title) / 2, 8), title, font=FONT, fill=DIM)
    y = BAR_H + PAD_Y
    for segs in rows[-ROWS:]:
        x = PAD_X
        for text, color, bold in segs:
            d.text((x, y), text, font=FONT_B if bold else FONT, fill=color)
            x += FONT.getlength(text)
        y += LINE_H
    return img


def prompt_row(cmd: str, cursor: bool) -> Row:
    row: Row = [("reda@laptop:~$ ", PALETTE[36], False), (cmd, TEXT, False)]
    if cursor:
        row.append(("\u2588", ACC, False))
    return row


def scene(out: list[Row], cmd: str, title: str, frames: list[Image.Image], durations: list[int], note: str | None = None, hold: int = 16) -> None:
    base: list[Row] = [[(note, DIM, False)]] if note else []
    for cur in (True, False, True):
        frames.append(draw_frame(base + [prompt_row("", cur)], title))
        durations.append(260)
    for i in range(1, len(cmd) + 1):
        frames.append(draw_frame(base + [prompt_row(cmd[:i], True)], title))
        durations.append(60)
    frames.append(draw_frame(base + [prompt_row(cmd, False)], title))
    durations.append(400)
    shown = base + [prompt_row(cmd, False)]
    step = 2
    for i in range(0, len(out), step):
        shown = base + [prompt_row(cmd, False)] + out[: i + step]
        frames.append(draw_frame(shown, title))
        durations.append(70)
    for _ in range(hold):
        frames.append(draw_frame(shown, title))
        durations.append(140)


def main() -> None:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parent / "assets" / "demo.gif"
    person = ansi_rows("person")
    company = ansi_rows("company")

    # scene 1: the panel, the phone number, the identity section and the profiles tied to the target
    a, _ = section(person, "Phone number")
    _, b = section(person, "Profiles tied")
    scene1 = person[:b]
    # scene 2: the panel, then DNS, subdomains and hosts
    dns = section(company, "DNS")
    subs = section(company, "Subdomains")
    hosts = section(company, "Hosts")
    panel_end = next(i for i, r in enumerate(company) if plain(r).startswith("\u2514"))
    scene2 = company[: panel_end + 1] + [[]] + company[dns[0] : dns[1]] + [[]] + company[subs[0] : subs[1]] + [[]] + company[hosts[0] : hosts[1]]

    frames: list[Image.Image] = []
    durations: list[int] = []
    scene(scene1, 'footprint person "Imogen Thackwray" -p "+44 20 7946 0958" -u imogen_tk', "footprint: what a stranger can find from a name and a number", frames, durations, hold=20)
    scene(scene2, 'footprint company "Halvard Logistics" -d halvardlogistics.example', "footprint: the same for a company and its domain", frames, durations, note="# and a company, from its name and domain", hold=24)
    pal = [f.quantize(colors=96, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE) for f in frames]
    pal[0].save(out, save_all=True, append_images=pal[1:], duration=durations, loop=0, optimize=True, disposal=1)
    size = out.stat().st_size
    print(f"wrote {out}: {len(frames)} frames, {frames[0].size[0]}x{frames[0].size[1]}, {size / 1024:.0f} KB, {sum(durations) / 1000:.1f} s")


if __name__ == "__main__":
    main()
