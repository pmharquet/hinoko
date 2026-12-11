"""Generate the favicon set from the 4th frame of public/fire.gif.

The frame is tinted with the brand colour (same maths as the PixelFlame
component) and scaled by whole numbers with nearest-neighbour sampling, so
the pixel art stays crisp.

Usage (from web/):  python scripts/favicons.py   (needs Pillow)
"""

from pathlib import Path

from PIL import Image, ImageSequence

PUBLIC = Path(__file__).resolve().parent.parent / "public"
FRAME = 3  # 4th frame
TINT = (0xFF, 0x6A, 0x1F)  # braise, the sidebar logo colour
WHITE_POINT = 196  # lightest grey of the GIF, mapped to the full tint
BACKGROUND = (0x0D, 0x0B, 0x0F, 255)  # app background, for opaque icons


def tinted_frame() -> Image.Image:
    gif = Image.open(PUBLIC / "fire.gif")
    frame = [f.convert("RGBA") for f in ImageSequence.Iterator(gif)][FRAME]
    out = Image.new("RGBA", frame.size)
    for x in range(frame.width):
        for y in range(frame.height):
            grey, _, _, alpha = frame.getpixel((x, y))
            if alpha:
                out.putpixel((x, y), (*(min(255, round(c * grey / WHITE_POINT)) for c in TINT), 255))
    return out


def icon(art: Image.Image, size: int, fill: float, background=None) -> Image.Image:
    """Square icon with the art scaled by the largest whole factor fitting `fill` of the side."""
    scale = max(1, int(size * fill) // max(art.size))
    scaled = art.resize((art.width * scale, art.height * scale), Image.NEAREST)
    canvas = Image.new("RGBA", (size, size), background or (0, 0, 0, 0))
    canvas.alpha_composite(scaled, ((size - scaled.width) // 2, (size - scaled.height) // 2))
    return canvas


# No SVG icon on purpose: browsers would pick it over the PNGs, and a 13 px
# grid drawn at 16 px gives uneven pixels.


def main() -> None:
    art = tinted_frame()

    # Browser tab icons: transparent, as large as possible.
    small = {size: icon(art, size, 1) for size in (16, 32, 48)}
    small[16].save(PUBLIC / "favicon-16x16.png")
    small[32].save(PUBLIC / "favicon-32x32.png")
    # Give the ICO each size pre-rendered, so Pillow does not resample (blur) them.
    small[48].save(PUBLIC / "favicon.ico", sizes=[(16, 16), (32, 32), (48, 48)], append_images=[small[16], small[32]])

    # Home-screen icons: opaque background with some padding.
    icon(art, 180, 0.75, BACKGROUND).save(PUBLIC / "apple-touch-icon.png")
    icon(art, 192, 0.75, BACKGROUND).save(PUBLIC / "android-chrome-192x192.png")
    icon(art, 512, 0.75, BACKGROUND).save(PUBLIC / "android-chrome-512x512.png")


if __name__ == "__main__":
    main()
