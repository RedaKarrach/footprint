"""Render docs/assets/social-preview.png (1280x640) and docs/assets/logo-512.png.

The mark is the one in docs/assets/logo.svg, drawn again with Pillow shapes: an amber sole,
a heel, five toes, and a trail of dim dots behind it. Nothing here is rasterised from the SVG,
so the script needs only Pillow and a monospace TTF.

    uv run --with pillow python docs/make_assets.py

Pillow is not a dependency of footprint, hence --with.
"""

from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter, ImageFont

BG = (10, 9, 8)
PLATE = (10, 9, 8)
ACC = (245, 184, 65)
ACC_DIM = (138, 106, 31)
TEXT = (232, 226, 214)
DIM = (140, 133, 120)
TRAIL = (74, 58, 18)
ASSETS = Path(__file__).parent / "assets"
SS = 4  # supersampling, for smooth curves

# the sole from logo.svg: M120 60 C150 52 176 74 176 110 C176 134 162 146 158 166
#                         C156 178 150 184 140 184 C122 184 110 164 108 140 C106 110 98 66 120 60 Z
SOLE = [
    ((120, 60), (150, 52), (176, 74), (176, 110)),
    ((176, 110), (176, 134), (162, 146), (158, 166)),
    ((158, 166), (156, 178), (150, 184), (140, 184)),
    ((140, 184), (122, 184), (110, 164), (108, 140)),
    ((108, 140), (106, 110), (98, 66), (120, 60)),
]
HEEL = (128, 206, 22, 14)  # cx, cy, rx, ry
TOES = [(100, 52, 10), (124, 36, 9), (146, 30, 8), (166, 38, 7), (182, 54, 6)]
TRAIL_DOTS = [(44, 226, 7), (66, 196, 6), (48, 160, 5), (70, 126, 4)]


def bezier(p0, p1, p2, p3, n: int = 24) -> list[tuple[float, float]]:
    pts = []
    for i in range(n + 1):
        t = i / n
        u = 1 - t
        x = u**3 * p0[0] + 3 * u**2 * t * p1[0] + 3 * u * t**2 * p2[0] + t**3 * p3[0]
        y = u**3 * p0[1] + 3 * u**2 * t * p1[1] + 3 * u * t**2 * p2[1] + t**3 * p3[1]
        pts.append((x, y))
    return pts


def font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont:
    candidates = [
        ("C:/Windows/Fonts/CascadiaMono.ttf", "C:/Windows/Fonts/CascadiaMono.ttf"),
        ("C:/Windows/Fonts/consola.ttf", "C:/Windows/Fonts/consolab.ttf"),
        ("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"),
        ("/System/Library/Fonts/Menlo.ttc", "/System/Library/Fonts/Menlo.ttc"),
    ]
    for regular, heavy in candidates:
        p = heavy if bold else regular
        if Path(p).exists():
            f = ImageFont.truetype(p, size)
            if bold and "Cascadia" in p:
                try:
                    f.set_variation_by_name("Bold")
                except Exception:  # noqa: BLE001
                    pass
            return f
    return ImageFont.load_default()


def mark(size: int, with_plate: bool, plate_color=PLATE) -> Image.Image:
    """The footprint mark on a size x size canvas, transparent background, drawn at SS x and scaled down."""
    s = size * SS / 256
    big = size * SS
    img = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    if with_plate:
        d.rounded_rectangle([0, 0, big - 1, big - 1], radius=int(56 * s), fill=plate_color + (255,))

    def shapes(layer: Image.Image, color: tuple[int, int, int], trail: tuple[int, int, int]) -> None:
        dd = ImageDraw.Draw(layer)
        poly = []
        for seg in SOLE:
            poly += [(x * s, y * s) for x, y in bezier(*seg)]
        dd.polygon(poly, fill=color + (255,))
        cx, cy, rx, ry = HEEL
        dd.ellipse([(cx - rx) * s, (cy - ry) * s, (cx + rx) * s, (cy + ry) * s], fill=color + (255,))
        for cx, cy, r in TOES:
            dd.ellipse([(cx - r) * s, (cy - r) * s, (cx + r) * s, (cy + r) * s], fill=color + (255,))
        for cx, cy, r in TRAIL_DOTS:
            dd.ellipse([(cx - r) * s, (cy - r) * s, (cx + r) * s, (cy + r) * s], fill=trail + (255,))

    glow = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    shapes(glow, ACC, ACC_DIM)
    glow = glow.filter(ImageFilter.GaussianBlur(radius=6 * s))
    img.alpha_composite(glow)
    img.alpha_composite(glow)
    front = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    shapes(front, ACC, ACC_DIM)
    img.alpha_composite(front)
    return img.resize((size, size), Image.Resampling.LANCZOS)


def glow_text(base: Image.Image, xy: tuple[int, int], text: str, f: ImageFont.FreeTypeFont, color: tuple[int, int, int], radius: int) -> None:
    layer = Image.new("RGBA", base.size, (0, 0, 0, 0))
    ImageDraw.Draw(layer).text(xy, text, font=f, fill=color + (255,))
    base.alpha_composite(layer.filter(ImageFilter.GaussianBlur(radius)))
    base.alpha_composite(layer)


def social() -> None:
    w, h = 1280, 640
    img = Image.new("RGBA", (w, h), BG + (255,))
    m = mark(230, with_plate=False)
    img.alpha_composite(m, (190, 170))
    title = font(118, bold=True)
    glow_text(img, (440, 215), "footprint", title, ACC, 10)
    small = font(20)
    tagline = "WHAT A STRANGER CAN FIND FROM A NAME AND A NUMBER"
    # letter-spaced tagline, drawn one character at a time
    x, y = 448, 352
    d = ImageDraw.Draw(img)
    for ch in tagline:
        d.text((x, y), ch, font=small, fill=DIM)
        x += small.getlength(ch) + 2.6
    # a trail of prints, fading in, like the wordmark
    d.line([(446, 406), (1096, 406)], fill=TRAIL, width=6)
    layer = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    dl = ImageDraw.Draw(layer)
    for i, (cx, r, a) in enumerate([(446, 4, 90), (576, 5, 128), (706, 6, 166), (836, 7, 204), (966, 8, 230), (1096, 9, 255)]):
        dl.ellipse([cx - r, 406 - r, cx + r, 406 + r], fill=ACC + (a,))
    img.alpha_composite(layer.filter(ImageFilter.GaussianBlur(5)))
    img.alpha_composite(layer)
    foot = font(22, bold=True)
    url = "github.com/RedaKarrach/footprint"
    d.text((w - 48 - foot.getlength(url), h - 60), url, font=foot, fill=ACC_DIM)
    out = ASSETS / "social-preview.png"
    img.convert("RGB").save(out, optimize=True)
    print(f"wrote {out}: {w}x{h}, {out.stat().st_size / 1024:.0f} KB")


def logo() -> None:
    out = ASSETS / "logo-512.png"
    mark(512, with_plate=True).save(out, optimize=True)
    print(f"wrote {out}: 512x512, {out.stat().st_size / 1024:.0f} KB")


if __name__ == "__main__":
    social()
    logo()
