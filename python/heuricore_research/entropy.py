"""Entropy analysis for malware research.

Mirrors the Rust engine's entropy analyzer but in pure Python for offline
exploration: whole-file Shannon entropy, a sliding window to locate high-entropy
regions, and per-section entropy for PE files (the strongest packing signal).

Pure standard library — no numpy required.
"""

from __future__ import annotations

import math
import struct
from dataclasses import dataclass
from pathlib import Path


def shannon_entropy(data: bytes) -> float:
    """Shannon entropy of ``data`` in bits per byte (0.0 - 8.0)."""
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    length = len(data)
    entropy = 0.0
    for c in counts:
        if c:
            p = c / length
            entropy -= p * math.log2(p)
    return entropy


def sliding_window_entropy(
    data: bytes, window: int = 256, step: int = 256
) -> list[tuple[int, float]]:
    """Entropy of successive windows, as ``(offset, entropy)`` pairs.

    Useful for spotting a packed/encrypted region embedded in an otherwise normal
    file (e.g. an appended payload).
    """
    out: list[tuple[int, float]] = []
    for off in range(0, max(len(data) - window + 1, 0), step):
        out.append((off, shannon_entropy(data[off : off + window])))
    return out


@dataclass
class SectionEntropy:
    name: str
    entropy: float
    size: int
    executable: bool


def pe_section_entropy(data: bytes) -> list[SectionEntropy]:
    """Per-section entropy for a PE file. Returns ``[]`` if not a valid PE.

    A minimal, defensive PE parser: DOS header -> PE signature -> COFF header ->
    optional header -> section table. We only read what we need for entropy, and
    bail out (returning what we have) on any malformed offset.
    """
    IMAGE_SCN_MEM_EXECUTE = 0x20000000
    try:
        if len(data) < 0x40 or data[:2] != b"MZ":
            return []
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
            return []
        coff = e_lfanew + 4
        (num_sections,) = struct.unpack_from("<H", data, coff + 2)
        (opt_size,) = struct.unpack_from("<H", data, coff + 16)
        section_table = coff + 20 + opt_size

        sections: list[SectionEntropy] = []
        for i in range(num_sections):
            base = section_table + i * 40
            if base + 40 > len(data):
                break
            raw_name = data[base : base + 8]
            name = raw_name.split(b"\x00", 1)[0].decode("latin-1", "replace")
            (raw_size,) = struct.unpack_from("<I", data, base + 16)
            (raw_ptr,) = struct.unpack_from("<I", data, base + 20)
            (characteristics,) = struct.unpack_from("<I", data, base + 36)
            body = data[raw_ptr : raw_ptr + raw_size]
            sections.append(
                SectionEntropy(
                    name=name,
                    entropy=shannon_entropy(body),
                    size=len(body),
                    executable=bool(characteristics & IMAGE_SCN_MEM_EXECUTE),
                )
            )
        return sections
    except (struct.error, IndexError):
        return []


def analyze_file(path: str | Path) -> dict:
    """Convenience report combining whole-file and per-section entropy."""
    data = Path(path).read_bytes()
    sections = pe_section_entropy(data)
    return {
        "path": str(path),
        "size": len(data),
        "overall_entropy": round(shannon_entropy(data), 4),
        "sections": [
            {
                "name": s.name,
                "entropy": round(s.entropy, 4),
                "size": s.size,
                "executable": s.executable,
            }
            for s in sections
        ],
    }
