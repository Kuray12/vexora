"""Extract VEXORA logo variants from the supplied brand assets.

The official logo is supplied only as raster artwork (``brand/source``). This
script does NOT redraw or redesign the logo. It crops the variants that already
exist on the brand board and removes their flat tile background with a
colour-to-alpha operation, so the marks can sit on any surface.

Re-run after replacing the source files:

    python brand/extract_logo.py

When vector (SVG) masters become available they should replace these outputs.
"""

from __future__ import annotations

from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "source"
OUT_WEB = ROOT.parent / "apps" / "web" / "public" / "brand"


def color_to_alpha(img: Image.Image, bg: tuple[int, int, int], threshold: float) -> Image.Image:
    """Make pixels close to ``bg`` transparent, un-mixing anti-aliased edges."""
    img = img.convert("RGBA")
    px = img.load()
    w, h = img.size
    for y in range(h):
        for x in range(w):
            r, g, b, _ = px[x, y]
            dist = max(abs(r - bg[0]), abs(g - bg[1]), abs(b - bg[2]))
            a = min(1.0, dist / threshold)
            if a <= 0.02:
                px[x, y] = (0, 0, 0, 0)
                continue
            # Recover the foreground colour that was blended over bg.
            nr = round((r - bg[0] * (1 - a)) / a)
            ng = round((g - bg[1] * (1 - a)) / a)
            nb = round((b - bg[2] * (1 - a)) / a)
            px[x, y] = (
                max(0, min(255, nr)),
                max(0, min(255, ng)),
                max(0, min(255, nb)),
                round(a * 255),
            )
    return img


def trim(img: Image.Image, pad: int = 4) -> Image.Image:
    bbox = img.getbbox()
    if not bbox:
        return img
    l, t, r, b = bbox
    return img.crop((max(0, l - pad), max(0, t - pad), min(img.width, r + pad), min(img.height, b + pad)))


def split_mark(img: Image.Image) -> Image.Image:
    alpha = img.getchannel("A")
    w, h = img.size
    seen_ink = False
    for x in range(w):
        col_has_ink = any(alpha.getpixel((x, y)) > 24 for y in range(h))
        if col_has_ink:
            seen_ink = True
        elif seen_ink and x > w * 0.12:
            return trim(img.crop((0, 0, x, h)))
    raise RuntimeError("could not locate gap between symbol and wordmark")


def main() -> None:
    OUT_WEB.mkdir(parents=True, exist_ok=True)
    board = Image.open(SRC / "brand-board.png").convert("RGB")
    icon = Image.open(SRC / "app-icon.png").convert("RGB")

    dark_bg = (4, 20, 41)
    light_bg = (242, 244, 249)

    variants = {
        # Horizontal logo for dark surfaces (white wordmark).
        "vexora-logo-dark.png": color_to_alpha(board.crop((40, 462, 405, 556)), dark_bg, 90),
        # Horizontal logo for light surfaces (navy wordmark).
        "vexora-logo-light.png": color_to_alpha(board.crop((470, 462, 822, 556)), light_bg, 90),
        # Monochrome horizontal logo.
        "vexora-logo-mono.png": color_to_alpha(board.crop((885, 462, 1192, 556)), light_bg, 90),
    }
    for name, img in variants.items():
        trim(img).save(OUT_WEB / name, optimize=True)
        print("wrote", OUT_WEB / name)

    # Symbol-only marks, split from the clean horizontal crops at the first
    # fully transparent column gap between the symbol and the wordmark.
    for src, dst in (("vexora-logo-dark.png", "vexora-mark.png"),
                     ("vexora-logo-light.png", "vexora-mark-light.png")):
        mark = split_mark(trim(variants[src]))
        mark.save(OUT_WEB / dst, optimize=True)
        variants[dst] = mark
        print("wrote", OUT_WEB / dst)

    # App icon (rounded tile, kept as-is with its background).
    app = icon.crop((300, 236, 954, 834)).resize((512, 470), Image.LANCZOS)
    app_sq = Image.new("RGB", (512, 512), (3, 10, 28))
    app_sq.paste(app, (0, 21))
    app_sq.save(OUT_WEB / "vexora-app-icon-512.png", optimize=True)

    # Favicons derived from the symbol.
    mark = trim(variants["vexora-mark.png"])
    side = max(mark.size)
    sq = Image.new("RGBA", (side, side), (0, 0, 0, 0))
    sq.paste(mark, ((side - mark.width) // 2, (side - mark.height) // 2), mark)
    sq.resize((180, 180), Image.LANCZOS).save(OUT_WEB / "apple-touch-icon.png")
    sq.resize((64, 64), Image.LANCZOS).save(
        ROOT.parent / "apps" / "web" / "src" / "app" / "icon.png"
    )
    print("wrote icons")


if __name__ == "__main__":
    main()
