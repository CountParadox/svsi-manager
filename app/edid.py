"""Build simple, valid EDIDs that tell a source which picture to send."""

# The unit's own EDIDs, chosen with setSettings:resetedid:<number>
FACTORY = {"0": "Factory, stereo", "1": "Factory, 7.1 audio", "3": "Factory, stereo, 4K60 4:2:0", "4": "Factory, 7.1 audio, 4K60 4:2:0",
           "5": "Factory, 7.1 audio, 4K60 HDR 4:2:2", "6": "Factory, ultra-wide 3440 × 1440", "7": "Factory, ultra-wide 3840 × 1080"}

# name: (label, width, height, refresh, pixel clock kHz, h front/sync/back, v front/sync/back, CTA code, positive sync)
MODES = {
    "720p60": ("1280 × 720, 60 Hz", 1280, 720, 60, 74250, (110, 40, 220), (5, 5, 20), 4, True),
    "1080p30": ("1920 × 1080, 30 Hz", 1920, 1080, 30, 74250, (88, 44, 148), (4, 5, 36), 34, True),
    "1080p50": ("1920 × 1080, 50 Hz", 1920, 1080, 50, 148500, (528, 44, 148), (4, 5, 36), 31, True),
    "1080p60": ("1920 × 1080, 60 Hz", 1920, 1080, 60, 148500, (88, 44, 148), (4, 5, 36), 16, True),
    "1200p60": ("1920 × 1200, 60 Hz", 1920, 1200, 60, 154000, (48, 32, 80), (3, 6, 26), None, False),
    "4k30": ("3840 × 2160, 30 Hz", 3840, 2160, 30, 297000, (176, 88, 296), (8, 10, 72), 95, True),
    "4k60": ("3840 × 2160, 60 Hz", 3840, 2160, 60, 594000, (176, 88, 296), (8, 10, 72), 97, True),
}


def _checksum(block):
    return bytes(block) + bytes([-sum(block) % 256])


def _text(tag, text):
    return bytes([0, 0, 0, tag, 0]) + (text.encode("ascii")[:12] + b"\n").ljust(13, b" ")


def _timing(mode):
    _, w, h, _, clock, (hf, hs, hb), (vf, vs, vb), _, positive = mode
    hblank, vblank = hf + hs + hb, vf + vs + vb
    return (clock // 10).to_bytes(2, "little") + bytes([
        w & 255, hblank & 255, w >> 8 << 4 | hblank >> 8,
        h & 255, vblank & 255, h >> 8 << 4 | vblank >> 8,
        hf & 255, hs & 255, (vf & 15) << 4 | vs & 15,
        hf >> 8 << 6 | hs >> 8 << 4 | vf >> 4 << 2 | vs >> 4,
        0, 0, 0, 0, 0, 0x1E if positive else 0x1A])


def build(name):
    """256-byte EDID preferring one mode, with stereo PCM audio and 720p60/1080p60 as fallbacks."""
    mode = MODES[name]
    clock = mode[4]
    max_clock = clock if name in ("720p60", "1080p30") else max(clock, 148500)
    base = bytes.fromhex("00ffffffffffff00")
    base += bytes([0x4E, 0xD3, sorted(MODES).index(name) + 1, 0, 0, 0, 0, 0, 1, 32, 1, 3])
    base += bytes([0x80, 0, 0, 0x78, 0x0E]) + bytes.fromhex("ee91a3544c99260f5054")
    base += bytes([0x21, 0x08, 0]) + b"\x01\x01" * 8
    base += _timing(mode) + _text(0xFC, "SVSI " + name)
    base += bytes([0, 0, 0, 0xFD, 0, 24, 61, 15, 136, min(255, -(-max_clock // 10000)), 0]) + b"\n" + b" " * 6
    base += _text(0xFE, "SVSI Manager") + b"\x01"

    codes = [c for c in dict.fromkeys((mode[7], 16, 4)) if c]
    if name in ("720p60", "1080p30"):  # never offer more than was asked for
        codes = list(dict.fromkeys((mode[7], 4)))
    video = bytes([0x40 | len(codes)] + [c | 0x80 if i == 0 and c < 64 else c for i, c in enumerate(codes)])
    audio = bytes([0x23, 0x09, 0x07, 0x07, 0x83, 0x01, 0, 0])
    tmds = min(max_clock, 340000)
    hdmi = bytes([0x67, 0x03, 0x0C, 0, 0x10, 0, 0, -(-tmds // 5000)])
    data = video + audio + hdmi
    if clock > 340000:
        data += bytes([0x67, 0xD8, 0x5D, 0xC4, 1, -(-clock // 5000), 0x80, 0])
    data += b"\xe2\x00\x4a"  # video capability: selectable range, underscanned
    ext = (bytes([2, 3, 4 + len(data), 0xC1]) + data).ljust(127, b"\0")
    return _checksum(base) + _checksum(ext)

