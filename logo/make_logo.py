"""Build the PuirkleFTP logo from the original mascot picture.

The character is used exactly as drawn (cut out of logo/source/mascot-original.webp);
a server rack and a file folder in the same outlined style are added around her.

    python logo/make_logo.py
Writes logo/mascot-cutout.png, logo/puirkleftp-logo.svg (the layout) and, after the
SVG is rendered to logo/puirkleftp-logo-raw.png, the final PNGs and .ico (see finish()).
"""
import base64
import io
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter

HERE = Path(__file__).resolve().parent
SRC = HERE / "source" / "mascot-original.webp"
CUT = HERE / "mascot-cutout.png"
SVG = HERE / "puirkleftp-logo.svg"
RAW = HERE / "puirkleftp-logo-raw.png"

# Part of the original picture with the character's head and upper body (the blender
# and the sack on the left/bottom are left out or hidden behind the folder).
CROP = (338, 88, 1046, 884)


def cutout():
    # The original already has a transparent background.
    rgba = Image.open(SRC).convert("RGBA")
    # Erase the top of the sack that pokes in at the bottom-left of the crop.
    ImageDraw.Draw(rgba).rectangle((0, 790, 470, rgba.height), fill=(0, 0, 0, 0))
    # ...and a stray speck above the headband.
    ImageDraw.Draw(rgba).rectangle((640, 0, 740, 97), fill=(0, 0, 0, 0))
    part = rgba.crop(CROP)
    part.save(CUT)
    return part.size


def layout(size):
    cw, ch = size
    s = 0.95
    gw, gh = cw * s, ch * s
    data = base64.b64encode(CUT.read_bytes()).decode()
    k = "#1E1E24"
    svg = f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024">
  <g stroke="{k}" stroke-width="18" stroke-linejoin="round" stroke-linecap="round">
    <!-- server rack -->
    <rect x="590" y="200" width="380" height="760" rx="44" fill="#2B2D35"/>
    <path d="M620 236 L620 920" stroke="#3C3F4B" stroke-width="20"/>
    <g fill="#3A3D48" stroke-width="12">
      <rect x="640" y="264" width="280" height="130" rx="20"/>
      <rect x="640" y="424" width="280" height="130" rx="20"/>
      <rect x="640" y="584" width="280" height="130" rx="20"/>
      <rect x="640" y="744" width="280" height="130" rx="20"/>
    </g>
    <g fill="#4BE15A" stroke-width="8">
      <circle cx="872" cy="329" r="20"/><circle cx="872" cy="489" r="20"/>
      <circle cx="872" cy="649" r="20"/><circle cx="872" cy="809" r="20"/>
    </g>
    <g stroke="#6B6F7D" stroke-width="16">
      <path d="M680 329h120M680 489h120M680 649h120M680 809h120"/>
    </g>
  </g>
  <image x="30" y="20" width="{gw:.1f}" height="{gh:.1f}" href="data:image/png;base64,{data}"/>
  <g stroke="{k}" stroke-width="18" stroke-linejoin="round" stroke-linecap="round">
    <!-- file folder held in front -->
    <path d="M70 700 Q70 670 100 670 L290 670 L332 716 L620 716 Q650 716 650 746 L650 960 Q650 990 620 990 L100 990 Q70 990 70 960 Z" fill="#E8A92E"/>
    <rect x="120" y="694" width="470" height="90" rx="10" fill="#FFFFFF" stroke-width="12"/>
    <path d="M150 730h300M150 758h220" stroke="#C9CCD6" stroke-width="12"/>
    <path d="M52 790 Q52 760 82 760 L640 760 Q672 760 668 792 L650 962 Q647 990 618 990 L102 990 Q74 990 70 962 Z" fill="#F7C64B"/>
    <path d="M90 800 L630 800" stroke="#FFE08A" stroke-width="16" stroke-linecap="round"/>
  </g>
</svg>
'''
    SVG.write_text(svg, encoding="utf-8")


def finish():
    """Sticker outline + export sizes from the rendered layout."""
    im = Image.open(RAW).convert("RGBA")
    a = im.getchannel("A")
    ring = a.filter(ImageFilter.MaxFilter(25)).point(lambda v: 255 if v > 8 else 0)
    out = Image.new("RGBA", im.size, (255, 255, 255, 0))
    white = Image.new("RGBA", im.size, (255, 255, 255, 255))
    out.paste(white, (0, 0), ring)
    out.alpha_composite(im)
    bbox = out.getbbox()
    out = out.crop(bbox)
    side = max(out.size) + 24
    sq = Image.new("RGBA", (side, side), (0, 0, 0, 0))
    sq.alpha_composite(out, ((side - out.width) // 2, (side - out.height) // 2))
    sq = sq.resize((1024, 1024), Image.LANCZOS)
    sq.save(HERE / "puirkleftp-logo.png")
    for n in (512, 256, 128, 64, 48, 32, 16):
        sq.resize((n, n), Image.LANCZOS).save(HERE / f"puirkleftp-logo-{n}.png")
    sq.save(HERE / "puirkleftp.ico", sizes=[(256, 256), (128, 128), (64, 64), (48, 48), (32, 32), (16, 16)])


if __name__ == "__main__":
    if sys.argv[1:] == ["finish"]:
        finish()
    else:
        layout(cutout())
