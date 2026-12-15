"""Build docs/demo.gif from real mcpfence runs.

Usage:  uv run --with pillow python scripts/demo_gif.py [command ...]

Every command really runs (colors forced on) and its output, colors included, is drawn
on an animated terminal. With no arguments it uses the DEMO list below.
"""

from __future__ import annotations

import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent

DEMO = [
    "mcpfence examples/vulnerable-project --no-hints",
    "mcpfence examples/vulnerable-project -f sarif -o mcpfence.sarif",
    "mcpfence examples/safe-project",
    "mcpfence inspect -- npx -y @modelcontextprotocol/server-memory",
]

WIDTH, HEIGHT = 1280, 660
MARGIN, LINE, SIZE = 22, 22, 16
BG, FG, PROMPT, GREY = (24, 26, 33), (230, 232, 238), (126, 211, 133), (150, 156, 170)
SGR = {
    "31": (240, 113, 120),
    "32": (126, 211, 133),
    "33": (240, 198, 116),
    "36": (110, 200, 220),
    "97": (255, 255, 255),
    "2": GREY,
}
BG_RED = (196, 52, 64)
FONTS = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "/Library/Fonts/Menlo.ttc",
    "C:/Windows/Fonts/consola.ttf",
]
ANSI = re.compile(r"\033\[([0-9;]*)m")

Segment = tuple[str, tuple, tuple | None]  # text, color, background


def font() -> ImageFont.FreeTypeFont:
    for path in FONTS:
        if Path(path).exists():
            return ImageFont.truetype(path, SIZE)
    return ImageFont.load_default()


def run(command: str) -> list[str]:
    args = shlex.split(command)
    if args[0] == "mcpfence":
        args = [sys.executable, "-m", "mcpfence", *args[1:]]
    env = {**os.environ, "FORCE_COLOR": "1", "npm_config_update_notifier": "false"}
    env.pop("NO_COLOR", None)
    done = subprocess.run(args, capture_output=True, text=True, cwd=ROOT, env=env)
    return (done.stderr + done.stdout).rstrip("\n").splitlines()


def parse(line: str) -> list[Segment]:
    segments: list[Segment] = []
    color, background, pos = FG, None, 0
    for match in ANSI.finditer(line):
        if match.start() > pos:
            segments.append((line[pos : match.start()], color, background))
        for code in (match.group(1) or "0").split(";"):
            if code == "0":
                color, background = FG, None
            elif code == "41":
                background = BG_RED
            elif code in SGR:
                color = SGR[code]
        pos = match.end()
    segments.append((line[pos:], color, background))
    if line.startswith("✓"):
        segments[0] = (segments[0][0], SGR["32"], None)
    return [s for s in segments if s[0]]


def frame(screen: list[list[Segment]], fnt, cursor: bool) -> Image.Image:
    img = Image.new("RGB", (WIDTH, HEIGHT), BG)
    draw = ImageDraw.Draw(img)
    for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        draw.ellipse((MARGIN + i * 22, 12, MARGIN + i * 22 + 12, 24), fill=c)
    visible = screen[-((HEIGHT - 50) // LINE) :]
    limit = WIDTH - MARGIN
    y = 44
    x = MARGIN
    for segments in visible:
        x = MARGIN
        for text, color, background in segments:
            if x >= limit:
                break
            width = fnt.getlength(text)
            if x + width > limit:
                while text and x + fnt.getlength(text + "…") > limit:
                    text = text[:-1]
                text += "…"
                width = fnt.getlength(text)
            if background:
                draw.rectangle((x, y + 1, x + width, y + LINE - 3), fill=background)
            draw.text((x, y), text, font=fnt, fill=color)
            x += width
        y += LINE
    if cursor and visible:
        draw.rectangle((x + 2, y - LINE + 3, x + 11, y - 3), fill=GREY)
    return img


def main(commands: list[str]) -> None:
    fnt = font()
    frames: list[Image.Image] = []
    durations: list[int] = []
    screen: list[list[Segment]] = []

    def snap(cursor: bool, ms: int) -> None:
        frames.append(frame(screen, fnt, cursor))
        durations.append(ms)

    for command in commands:
        output = [o for o in run(command) if not o.startswith("npm notice")]
        screen.append([("$ ", PROMPT, None)])
        snap(True, 500)
        for i in range(2, len(command) + 1, 2):
            screen[-1] = [("$ ", PROMPT, None), (command[:i], FG, None)]
            snap(True, 40)
        screen[-1] = [("$ ", PROMPT, None), (command, FG, None)]
        snap(True, 350)
        step = 1 if len(output) > 12 else len(output)
        for i in range(0, len(output), step):
            screen.extend(parse(line) for line in output[i : i + step])
            snap(False, 70 if step == 1 else 0)
        screen.append([])
        snap(False, 2600 if len(output) > 12 else 1900)
    screen.append([("$ ", PROMPT, None)])
    snap(True, 2500)

    target = ROOT / "docs" / "demo.gif"
    target.parent.mkdir(exist_ok=True)
    keep = [(f, d) for f, d in zip(frames, durations, strict=True) if d > 0]
    images = [f.quantize(colors=48, method=Image.Quantize.MEDIANCUT) for f, _ in keep]
    images[0].save(
        target,
        save_all=True,
        append_images=images[1:],
        duration=[d for _, d in keep],
        loop=0,
        optimize=True,
    )
    print(f"{target} ({target.stat().st_size // 1024} KB, {len(images)} frames)")


if __name__ == "__main__":
    main(sys.argv[1:] or DEMO)
