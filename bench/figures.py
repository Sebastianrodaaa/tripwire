"""Render the banner and measured results as monochrome PNGs (requires Pillow)."""

import argparse
import json
import random
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

FONTS = Path("/usr/share/fonts/truetype/dejavu")


def font(size, name="DejaVuSansMono.ttf"):
    return ImageFont.truetype(str(FONTS / name), size)


def ornament():
    mask = Image.new("L", (184, 180))
    draw = ImageDraw.Draw(mask)
    for offset in (0, 9, 19):
        draw.line(
            [(0, 14 + offset), (47, 38 + offset), (63, 57 + offset), (128, 66 + offset),
             (149, 88 + offset), (184, 88 + offset)],
            fill=225 - 7 * offset, width=2,
        )
        draw.line(
            [(0, 164 - offset), (47, 140 - offset), (63, 121 - offset),
             (128, 112 - offset), (149, 90 - offset), (184, 90 - offset)],
            fill=225 - 7 * offset, width=2,
        )
    draw.polygon([(17, 89), (47, 59), (86, 59), (117, 89), (86, 119), (47, 119)], fill=172)
    draw.polygon([(27, 89), (51, 66), (82, 66), (108, 89), (82, 112), (51, 112)], fill=24)
    draw.rounded_rectangle((46, 87, 86, 108), radius=3, fill=242)
    draw.arc((53, 71, 79, 98), 180, 360, fill=242, width=4)
    draw.ellipse((63, 92, 69, 98), fill=0)
    draw.line((66, 95, 66, 101), fill=0, width=2)
    rng = random.Random(11)
    stipple = Image.new("1", mask.size)
    for y in range(mask.height):
        for x in range(mask.width):
            value = mask.getpixel((x, y))
            if rng.random() < value / 255 or rng.random() < .035 * (1 - x / mask.width):
                stipple.putpixel((x, y), 255)
    return stipple


def banner(path):
    canvas = Image.new("1", (600, 180))
    side = ornament()
    canvas.paste(side, (0, 0))
    canvas.paste(side.transpose(Image.Transpose.FLIP_LEFT_RIGHT), (416, 0))
    draw = ImageDraw.Draw(canvas)
    draw.text((300, 70), "tripwire", fill=255, font=font(54, "DejaVuSerif-Bold.ttf"), anchor="mm")
    draw.text((300, 121), "plant a decoy.", fill=255, font=font(11, "DejaVuSansMono-Bold.ttf"), anchor="mm")
    draw.text((300, 138), "stop at the context boundary.", fill=255, font=font(11), anchor="mm")
    canvas.resize((1440, 432), Image.Resampling.NEAREST).save(path)


def results_chart(results, path):
    canvas = Image.new("RGB", (1440, 515), "#f6f5f0")
    draw = ImageDraw.Draw(canvas)
    ink, grey, rule = "#121212", "#64635e", "#d4d2cb"
    bold = font(36, "DejaVuSerif-Bold.ttf")
    body, small = font(23), font(16)
    draw.text((50, 40), "The boundary replay", fill=ink, font=bold)
    draw.text((51, 96), f"SYNTHETIC  /  {results['model_id']}  /  {results['total']['pairs']} fixture pairs", fill=grey, font=small)
    draw.line((48, 137, 1392, 137), fill=ink, width=2)
    draw.text((50, 158), "Surface", fill=grey, font=small)
    draw.text((302, 158), "Exposure recall", fill=grey, font=small)
    draw.text((753, 158), "Benign stops", fill=grey, font=small)
    draw.text((970, 158), "Gate overhead (median / p95, µs)", fill=grey, font=small)
    for i, (surface, row) in enumerate(results["by_surface"].items()):
        y = 193 + i * 53
        draw.line((48, y - 4, 1392, y - 4), fill=rule)
        draw.text((50, y + 8), surface, fill=ink, font=body)
        for cell in range(row["pairs"]):
            x = 302 + cell * 52
            draw.rectangle(
                (x, y + 9, x + 43, y + 35), fill=ink if cell < row["detected"] else None,
                outline=ink, width=2,
            )
        draw.text((753, y + 8), f"{row['benign_false_positives']}/{row['pairs']}", fill=ink, font=body)
        draw.text((970, y + 8), f"{row['median_gate_us_per_run']:.1f} / {row['p95_gate_us_per_run']:.1f}", fill=ink, font=body)
    draw.line((48, 451, 1392, 451), fill=ink, width=2)
    draw.text((50, 472), "FILLED = DETECTED   /   OPEN = MISSED   /   SCAN TIME ONLY; EXCLUDES DOCKER AND INFERENCE", fill=grey, font=small)
    canvas.save(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", default="bench/results.json", type=Path)
    args = parser.parse_args()
    results = json.loads(args.results.read_text())
    banner("assets/banner.png")
    results_chart(results, "assets/results.png")


if __name__ == "__main__":
    main()
