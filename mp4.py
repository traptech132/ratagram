"""Write a screen recording as MP4 without ffmpeg.

`record` used to fall back to an animated GIF whenever ffmpeg was missing, and
ffmpeg is missing on a stock Windows install. A GIF is palette-limited and has
no seek index, so the timeline cannot be dragged and the picture looks blurry.
That fallback is gone. Instead this module writes the container itself:

    ISO/IEC 14496-12 (MP4), one JPEG sample per frame, 1000 tick timescale

Every sample is a sync sample and a chunk of its own, which keeps stsc/stco
trivial and means the file carries no inter-frame state. Anything built on
libavformat - Telegram's own pipeline included - demuxes and decodes it with
correct timestamps. When ffmpeg *is* present, `record` prefers it for H.264 and
never reaches this module.
"""

import struct

TIMESCALE = 1000

# 16.16 fixed point identity, used by both mvhd and tkhd.
_UNITY = struct.pack(">9i", 0x10000, 0, 0, 0, 0x10000, 0, 0, 0, 0x40000000)


def _box(kind, *payload):
    body = b"".join(payload)
    return struct.pack(">I", len(body) + 8) + kind + body


def _full(kind, version, flags, *payload):
    return _box(kind, struct.pack(">I", (version << 24) | flags), *payload)


def _desc(size):
    """Descriptor length: one byte below 128, otherwise the four byte form."""
    if size < 0x80:
        return bytes([size])
    return bytes(
        [
            0x80 | ((size >> 21) & 0x7F),
            0x80 | ((size >> 14) & 0x7F),
            0x80 | ((size >> 7) & 0x7F),
            size & 0x7F,
        ]
    )


def _esds(bitrate):
    """Elementary stream descriptor for JPEG video (objectTypeIndication 0x6C).

    Without this the track is a bare sample description and demuxers refuse to
    map the samples to a codec.
    """
    sl_config = b"\x06" + _desc(1) + b"\x02"
    decoder_config = (
        b"\x04"
        + _desc(13)
        + bytes([0x6C, 0x11])          # JPEG; visual stream, reserved bit set
        + b"\x00\x00\x00"              # bufferSizeDB
        + struct.pack(">I", bitrate)   # maxBitrate
        + struct.pack(">I", bitrate)   # avgBitrate
    )
    elementary = (
        b"\x03" + _desc(3 + len(decoder_config)) + b"\x00\x01" + b"\x00"
        + decoder_config
        + sl_config
    )
    return _full(b"esds", 0, 0, elementary)


def _sample_entry(width, height, bitrate):
    # A Pascal string: one length byte followed by 31 padded bytes. Building it
    # from the name itself keeps the header valid whatever the name is; a
    # hardcoded length byte silently lies as soon as the label changes.
    label = b"Ratagram Video"[:31]
    compressor = bytes([len(label)]) + label.ljust(31, b"\x00")
    assert len(compressor) == 32
    entry = (
        b"\x00" * 6                          # reserved
        + struct.pack(">H", 1)               # data_reference_index
        + struct.pack(">HH", 0, 0)           # pre_defined, reserved
        + struct.pack(">III", 0, 0, 0)       # pre_defined[3]
        + struct.pack(">HH", width, height)
        + struct.pack(">II", 0x00480000, 0x00480000)  # 72 dpi
        + struct.pack(">I", 0)               # reserved
        + struct.pack(">H", 1)               # frame_count
        + compressor
        + struct.pack(">Hh", 0x0018, -1)     # depth 24, pre_defined -1
        + _esds(bitrate)
    )
    return _box(b"mp4v", entry)


def _stts(frames):
    """Run-length encode per-frame durations; equal neighbours share an entry."""
    runs = []
    for _frame, duration in frames:
        duration = max(1, int(duration))
        if runs and runs[-1][1] == duration:
            runs[-1][0] += 1
        else:
            runs.append([1, duration])
    return _full(
        b"stts",
        0,
        0,
        struct.pack(">I", len(runs)),
        b"".join(struct.pack(">II", count, delta) for count, delta in runs),
    )


def _moov(frames, offsets, width, height, duration, bitrate):
    mvhd = _full(
        b"mvhd",
        0,
        0,
        struct.pack(">IIII", 0, 0, TIMESCALE, duration),
        struct.pack(">I", 0x00010000),   # rate 1.0
        struct.pack(">H", 0x0100),       # volume 1.0
        b"\x00" * 10,                    # reserved
        _UNITY,
        b"\x00" * 24,                    # pre_defined
        struct.pack(">I", 2),            # next_track_ID
    )
    tkhd = _full(
        b"tkhd",
        0,
        7,  # enabled | in_movie | in_preview
        struct.pack(">IIIII", 0, 0, 1, 0, duration),
        b"\x00" * 8,                     # reserved
        struct.pack(">hhhh", 0, 0, 0, 0),  # layer, alternate_group, volume, reserved
        _UNITY,
        struct.pack(">II", width << 16, height << 16),
    )
    mdhd = _full(
        b"mdhd",
        0,
        0,
        struct.pack(">IIII", 0, 0, TIMESCALE, duration),
        struct.pack(">HH", 0x55C4, 0),   # language 'und', pre_defined
    )
    hdlr = _full(b"hdlr", 0, 0, b"\x00" * 4, b"vide", b"\x00" * 12, b"Ratagram\x00")
    vmhd = _full(b"vmhd", 0, 1, b"\x00" * 8)
    dinf = _box(
        b"dinf",
        _full(b"dref", 0, 0, struct.pack(">I", 1), _full(b"url ", 0, 1)),
    )
    stbl = _box(
        b"stbl",
        _full(b"stsd", 0, 0, struct.pack(">I", 1), _sample_entry(width, height, bitrate)),
        _stts(frames),
        _full(b"stsc", 0, 0, struct.pack(">I", 1), struct.pack(">III", 1, 1, 1)),
        _full(
            b"stsz",
            0,
            0,
            struct.pack(">II", 0, len(frames)),
            b"".join(struct.pack(">I", len(frame)) for frame, _duration in frames),
        ),
        _full(
            b"stco",
            0,
            0,
            struct.pack(">I", len(offsets)),
            b"".join(struct.pack(">I", offset) for offset in offsets),
        ),
    )
    minf = _box(b"minf", vmhd, dinf, stbl)
    mdia = _box(b"mdia", mdhd, hdlr, minf)
    trak = _box(b"trak", tkhd, mdia)
    return _box(b"moov", mvhd, trak)


def write_mjpeg_mp4(path, frames, width, height):
    """Write ``[(jpeg_bytes, duration_ticks), ...]`` to ``path`` as MP4.

    Returns the media duration in milliseconds. Raises ValueError on no frames.
    """
    if not frames:
        raise ValueError("no frames to write")
    payload = b"".join(frame for frame, _duration in frames)
    duration = sum(int(duration) for _frame, duration in frames)
    bitrate = int(len(payload) * 8 * TIMESCALE / max(1, duration))

    ftyp = _box(b"ftyp", b"isom", struct.pack(">I", 512), b"isomiso2mp41")
    mdat = _box(b"mdat", payload)

    # One chunk per sample, so each sample offset is simply where its bytes land.
    offsets = []
    offset = len(ftyp) + 8
    for frame, _duration in frames:
        offsets.append(offset)
        offset += len(frame)

    moov = _moov(frames, offsets, width, height, duration, bitrate)
    with open(path, "wb") as handle:
        handle.write(ftyp)
        handle.write(mdat)
        handle.write(moov)
    return duration
