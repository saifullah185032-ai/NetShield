"""Regenerates every NetShield logo asset (the shield with a network-graph "N").
Run from the repository folder:  python tools/make_logo.py        (needs: pip install pillow)
Writes: assets/netshield.ico and assets/netshield-<size>.png, src/NetShield.Desktop/Assets/*, installer/wizard-*.bmp
After changing the design also refresh the embedded report logo in src/NetShield.HostAssessment/BrandLogo.cs (base64 of a 96 px PNG).
"""
import os
import shutil

from PIL import Image, ImageDraw, ImageFont

GREEN = (61, 220, 151)
DARK_TOP = (30, 37, 46)
DARK_BOT = (10, 13, 17)
INK = (15, 18, 22)
SS = 2            # supersampling factor
CANVAS = 1024


def bez(p0, p1, p2, p3, n=60):
    pts = []
    for i in range(n + 1):
        t = i / n
        u = 1 - t
        pts.append((u**3 * p0[0] + 3 * u * u * t * p1[0] + 3 * u * t * t * p2[0] + t**3 * p3[0],
                    u**3 * p0[1] + 3 * u * u * t * p1[1] + 3 * u * t * t * p2[1] + t**3 * p3[1]))
    return pts


def shield_points(scale=1.0, cx=512, cy=520):
    right = [(512, 40), (930, 170), (930, 540)] + bez((930, 540), (930, 780), (740, 900), (512, 985))[1:]
    left = [(1024 - x, y) for (x, y) in reversed(right)][1:-1]
    return [(cx + (x - cx) * scale, cy + (y - cy) * scale) for x, y in right + left]


def render(size):
    n = CANVAS * SS
    k = SS
    img = Image.new("RGBA", (n, n), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.polygon([(x * k, y * k) for x, y in shield_points(1.0)], fill=GREEN + (255,))
    mask = Image.new("L", (n, n), 0)
    ImageDraw.Draw(mask).polygon([(x * k, y * k) for x, y in shield_points(0.915)], fill=255)
    grad = Image.new("RGBA", (n, n))
    gd = ImageDraw.Draw(grad)
    for y in range(n):
        c = tuple(int(DARK_TOP[i] + (DARK_BOT[i] - DARK_TOP[i]) * y / n) for i in range(3))
        gd.line([(0, y), (n, y)], fill=c + (255,))
    img.paste(grad, (0, 0), mask)
    d = ImageDraw.Draw(img)
    pts = [(340, 720), (340, 330), (684, 720), (684, 330)]
    for p, q in zip(pts, pts[1:]):
        d.line([(p[0] * k, p[1] * k), (q[0] * k, q[1] * k)], fill=GREEN + (255,), width=58 * k)
    for p in pts:
        d.ellipse([(p[0] - 58) * k, (p[1] - 58) * k, (p[0] + 58) * k, (p[1] + 58) * k], fill=GREEN + (255,))
        d.ellipse([(p[0] - 26) * k, (p[1] - 26) * k, (p[0] + 26) * k, (p[1] + 26) * k], fill=INK + (255,))
    return img.resize((size, size), Image.LANCZOS)


def main():
    os.makedirs("assets", exist_ok=True)
    os.makedirs("src/NetShield.Desktop/Assets", exist_ok=True)
    for s in (1024, 512, 256, 128, 64, 48, 32):
        render(s).save(f"assets/netshield-{s}.png")
    render(256).save("assets/netshield.ico", sizes=[(256, 256), (128, 128), (64, 64), (48, 48), (32, 32), (24, 24), (16, 16)])
    shutil.copy("assets/netshield.ico", "src/NetShield.Desktop/Assets/netshield.ico")
    shutil.copy("assets/netshield-64.png", "src/NetShield.Desktop/Assets/netshield-64.png")
    shutil.copy("assets/netshield-256.png", "src/NetShield.Desktop/Assets/netshield-256.png")

    bold = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 22)
    mono = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 11)
    w, h = 164, 314
    side = Image.new("RGB", (w, h), (15, 18, 22))
    sd = ImageDraw.Draw(side)
    for y in range(h):
        c = tuple(int(a + (b - a) * y / h) for a, b in zip((24, 30, 38), (9, 12, 15)))
        sd.line([(0, y), (w, y)], fill=c)
    logo = render(112)
    side.paste(logo, (26, 34), logo)
    sd.text((18, 168), "NET", font=bold, fill=(230, 244, 236))
    sd.text((18 + sd.textlength("NET", font=bold), 168), "SHIELD", font=bold, fill=GREEN)
    sd.text((18, 200), "network security", font=mono, fill=(120, 135, 128))
    sd.text((18, 214), "platform", font=mono, fill=(120, 135, 128))
    sd.rectangle([18, 246, w - 18, 248], fill=GREEN)
    side.save("installer/wizard-large.bmp", "BMP")
    small = Image.new("RGB", (55, 55), (15, 18, 22))
    lg = render(48)
    small.paste(lg, (4, 4), lg)
    small.save("installer/wizard-small.bmp", "BMP")


if __name__ == "__main__":
    main()
