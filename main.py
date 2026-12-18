#!/usr/bin/env python3
"""Deny Everything: The Cat on the Keyboard.

Writes the entry picture to /output/entry.png. The picture is a single
frame gag: an orange tabby caught sitting on a keyboard, one paw still
planted on the red ENTER key, the other raised in denial, a crooked
halo over its head, and the gibberish it typed already marked SENT on
the monitor behind it. It insists: "I CAN EXPLAIN."

The program validates the bundled PNG against the gate limits
(1024x1024, at most 1 MiB) before writing it out atomically, so a
corrupt or oversized asset fails loudly instead of silently.
"""

import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SOURCE = os.path.join(HERE, "cat.png")
OUTPUT = "/output/entry.png"
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
MAX_BYTES = 1_048_576
EXPECTED_SIZE = (1024, 1024)


def png_dimensions(data: bytes) -> tuple[int, int]:
    """Read width and height from a PNG IHDR chunk."""
    if len(data) < 24 or not data.startswith(PNG_SIGNATURE):
        raise ValueError("asset is not a PNG file")
    if data[12:16] != b"IHDR":
        raise ValueError("PNG has no IHDR chunk")
    width, height = struct.unpack(">II", data[16:24])
    return width, height


def load_picture() -> bytes:
    with open(SOURCE, "rb") as handle:
        data = handle.read()
    if len(data) > MAX_BYTES:
        raise ValueError(f"picture is {len(data)} bytes, over the 1 MiB gate")
    size = png_dimensions(data)
    if size != EXPECTED_SIZE:
        raise ValueError(f"picture is {size[0]}x{size[1]}, expected 1024x1024")
    return data


def write_atomically(path: str, data: bytes) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp_path = path + ".tmp"
    with open(tmp_path, "wb") as handle:
        handle.write(data)
    os.replace(tmp_path, path)


def main() -> int:
    try:
        data = load_picture()
    except (OSError, ValueError) as error:
        print(f"cannot write entry picture: {error}", file=sys.stderr)
        return 1
    write_atomically(OUTPUT, data)
    print(f"wrote {OUTPUT} ({len(data)} bytes, 1024x1024)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
