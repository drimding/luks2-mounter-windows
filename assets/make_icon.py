"""Draws icon.ico and icon.png: a key above a disk. Needs Pillow."""
from pathlib import Path
from PIL import Image, ImageDraw

DARK, EDGE, GREY = (38, 42, 56, 255), (104, 112, 138, 255), (190, 196, 210, 255)
WHITE, GOLD = (255, 255, 255, 255), (255, 196, 61, 255)


def draw(size):
    k = 8 * size / 256  # drawn 8 times larger, then reduced
    small = size <= 32
    image = Image.new("RGBA", (size * 8, size * 8))
    d = ImageDraw.Draw(image)

    def box(x0, y0, x1, y1, radius, fill):
        d.rounded_rectangle([x0 * k, y0 * k, x1 * k, y1 * k], radius * k, fill=fill)

    def dot(x, y, r, fill):
        d.ellipse([(x - r) * k, (y - r) * k, (x + r) * k, (y + r) * k], fill=fill)

    # The edge keeps the icon visible on a dark taskbar.
    edge = 8 if small else 4
    box(8, 8, 248, 248, 52, EDGE)
    box(8 + edge, 8 + edge, 248 - edge, 248 - edge, 52 - edge, DARK)
    # The disk.
    box(28, 150, 228, 220, 18, WHITE)
    dot(58, 185, 14 if small else 10, DARK)
    if not small:
        box(84, 179, 140, 191, 6, GREY)
    # The key.
    half = 14 if small else 11
    dot(82, 86, 44, GOLD)
    dot(82, 86, 19, DARK)
    box(118, 86 - half, 222, 86 + half, 6, GOLD)
    box(170, 86, 188, 122, 4, GOLD)
    box(202, 86, 222, 130, 4, GOLD)
    return image.resize((size, size), Image.LANCZOS)


here = Path(__file__).parent
images = [draw(size) for size in (16, 20, 24, 32, 40, 48, 64, 128, 256)]
images[-1].save(here / "icon.png", optimize=True)
images[-1].save(here / "icon.ico", append_images=images[:-1], sizes=[i.size for i in images])
