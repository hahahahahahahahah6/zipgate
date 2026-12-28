"""Hand-rolled ZIP64 auditor.

Parses local file headers and central directory entries directly from the
byte stream (instead of trusting ``zipfile``, which silently tolerates the
malformations we want to catch) and validates ZIP64 extra fields.
"""

from __future__ import annotations

import mmap
import struct
from dataclasses import dataclass, field
from enum import Enum

LOCAL_SIG = 0x04034B50
CENTRAL_SIG = 0x02014B50
EOCD_SIG = 0x06054B50
ZIP64_EOCD_SIG = 0x06064B50
ZIP64_LOCATOR_SIG = 0x07064B50
ZIP64_EXTRA_ID = 0x0001

U16_MAX = 0xFFFF
U32_MAX = 0xFFFFFFFF


class Verdict(str, Enum):
    VALID = "VALID"
    INVALID = "INVALID"
    UNREADABLE = "UNREADABLE"


@dataclass
class Finding:
    entry: str
    rule: str
    detail: str


@dataclass
class AuditResult:
    verdict: Verdict
    findings: list[Finding] = field(default_factory=list)


def _u16(b: bytes, o: int) -> int:
    return struct.unpack_from("<H", b, o)[0]


def _u32(b: bytes, o: int) -> int:
    return struct.unpack_from("<I", b, o)[0]


def _u64(b: bytes, o: int) -> int:
    return struct.unpack_from("<Q", b, o)[0]


def _parse_extras(extra: bytes, findings: list[Finding], name: str, location: str) -> dict[int, bytes]:
    out: dict[int, bytes] = {}
    o = 0
    while o < len(extra):
        if o + 4 > len(extra):
            findings.append(Finding(name, "MALFORMED_EXTRA", f"{location} extra has an incomplete field header"))
            break
        fid, size = struct.unpack_from("<HH", extra, o)
        end = o + 4 + size
        if end > len(extra):
            findings.append(Finding(name, "MALFORMED_EXTRA", f"{location} extra field extends beyond its block"))
            break
        if fid == ZIP64_EXTRA_ID and fid in out:
            findings.append(Finding(name, "DUPLICATE_ZIP64_EXTRA", f"duplicate {location} ZIP64 extra"))
        else:
            out[fid] = extra[o + 4:end]
        o = end
    return out


def _expected_zip64_len(
    *,
    uncompressed_maxed: bool,
    compressed_maxed: bool,
    offset_maxed: bool = False,
    disk_maxed: bool = False,
) -> int:
    """Byte length the ZIP64 extra data must have, per APPNOTE 4.5.3.

    Fields appear in fixed order and only for values that are 0xFFFF /
    0xFFFFFFFF in the carrying header: uncompressed size (8), compressed
    size (8), local header offset (8), disk start number (4).
    """
    n = 0
    if uncompressed_maxed:
        n += 8
    if compressed_maxed:
        n += 8
    if offset_maxed:
        n += 8
    if disk_maxed:
        n += 4
    return n


@dataclass
class _LocalEntry:
    name: str
    raw_name: bytes
    flags: int
    offset: int
    compressed_size: int
    uncompressed_size: int
    zip64_data: bytes | None


@dataclass
class _CentralEntry:
    name: str
    raw_name: bytes
    flags: int
    compressed_size: int
    uncompressed_size: int
    local_offset: int | None
    end: int


def _read_local(data, offset: int, findings: list[Finding]) -> _LocalEntry | None:
    if offset < 0 or offset + 30 > len(data) or _u32(data, offset) != LOCAL_SIG:
        findings.append(Finding("", "BAD_LOCAL_SIG", f"no local header at offset {offset}"))
        return None
    csize, usize = _u32(data, offset + 18), _u32(data, offset + 22)
    fn_len, ex_len = _u16(data, offset + 26), _u16(data, offset + 28)
    end = offset + 30 + fn_len + ex_len
    if end > len(data):
        findings.append(Finding("", "TRUNCATED_LOCAL_HEADER", f"local header at {offset} extends beyond EOF"))
        return None
    raw = data[offset + 30:offset + 30 + fn_len]
    name = raw.decode("utf-8", "replace")
    extra = data[offset + 30 + fn_len:end]
    extras = _parse_extras(extra, findings, name, "local")
    return _LocalEntry(name, raw, _u16(data, offset + 6), offset, csize, usize, extras.get(ZIP64_EXTRA_ID))


def _read_central(data, offset: int, cd_end: int, findings: list[Finding]) -> _CentralEntry | None:
    if offset < 0 or offset + 46 > min(len(data), cd_end) or _u32(data, offset) != CENTRAL_SIG:
        findings.append(Finding("", "BAD_CENTRAL_SIG", f"no complete central header at offset {offset}"))
        return None
    csize, usize = _u32(data, offset + 20), _u32(data, offset + 24)
    fn_len, ex_len, co_len = (_u16(data, offset + i) for i in (28, 30, 32))
    disk, lho = _u16(data, offset + 34), _u32(data, offset + 42)
    end = offset + 46 + fn_len + ex_len + co_len
    if end > min(len(data), cd_end):
        findings.append(Finding("", "TRUNCATED_CENTRAL_HEADER", f"central header at {offset} extends beyond directory or EOF"))
        return None
    raw = data[offset + 46:offset + 46 + fn_len]
    name = raw.decode("utf-8", "replace")
    extras = _parse_extras(data[offset + 46 + fn_len:offset + 46 + fn_len + ex_len], findings, name, "central")
    z64 = extras.get(ZIP64_EXTRA_ID)
    expected = _expected_zip64_len(uncompressed_maxed=usize == U32_MAX, compressed_maxed=csize == U32_MAX, offset_maxed=lho == U32_MAX, disk_maxed=disk == U16_MAX)
    if z64 is None and expected:
        findings.append(Finding(name, "MISSING_ZIP64", "central header has maxed fields but no ZIP64 extra"))
    elif z64 is not None:
        if not expected and len(z64):
            findings.append(Finding(name, "SPURIOUS_ZIP64_CENTRAL", "central ZIP64 extra has data but no maxed fields"))
        elif len(z64) != expected:
            findings.append(Finding(name, "ZIP64_LENGTH_MISMATCH", f"central ZIP64 extra is {len(z64)} bytes, expected {expected}"))
    pos = 0
    def take(value, maximum, width):
        nonlocal pos
        if value != maximum:
            return value
        start = pos
        pos += width
        return int.from_bytes(z64[start:pos], "little") if z64 is not None and len(z64) >= pos else None
    usize = take(usize, U32_MAX, 8)
    csize = take(csize, U32_MAX, 8)
    lho = take(lho, U32_MAX, 8)
    disk = take(disk, U16_MAX, 4)
    if disk not in (0, None):
        findings.append(Finding(name, "MULTI_DISK_UNSUPPORTED", "central entry starts on another disk"))
    return _CentralEntry(name, raw, _u16(data, offset + 8), csize, usize, lho, end)


def _find_eocd(data):
    # Search all candidates, including those followed by trailing data.
    sig = struct.pack("<I", EOCD_SIG)
    end = len(data)
    plausible = None
    while True:
        idx = data.rfind(sig, 0, end)
        if idx < 0:
            return plausible
        if idx + 22 <= len(data):
            record_end = idx + 22 + _u16(data, idx + 20)
            if record_end == len(data):
                return idx
            if record_end < len(data) and plausible is None:
                plausible = idx
        end = idx


def _check_local_zip64(entry: _LocalEntry, findings: list[Finding]) -> None:
    """The wheel 0.47.0 rule: no spurious ZIP64 extra in local headers."""
    c_maxed = entry.compressed_size == U32_MAX
    u_maxed = entry.uncompressed_size == U32_MAX
    expected = _expected_zip64_len(uncompressed_maxed=u_maxed, compressed_maxed=c_maxed)
    if entry.zip64_data is None:
        if expected:
            findings.append(
                Finding(entry.name, "MISSING_ZIP64",
                        "size is 0xFFFFFFFF but no ZIP64 extra field present")
            )
        return
    actual = len(entry.zip64_data)
    if expected == 0 and actual > 0:
        # pypa/wheel#692: wheel 0.47.0 wrote an 8-byte ZIP64 extra into
        # local headers whose 32-bit sizes were perfectly fine.
        findings.append(
            Finding(entry.name, "SPURIOUS_ZIP64_LOCAL",
                    f"local header carries {actual}-byte ZIP64 extra but no "
                    f"size field is 0xFFFFFFFF")
        )
    elif actual != expected:
        # astral-sh/uv#19440 class: overlong (or short) extra field.
        findings.append(
            Finding(entry.name, "ZIP64_LENGTH_MISMATCH",
                    f"ZIP64 extra is {actual} bytes, expected {expected} "
                    f"for the maxed-out fields")
        )


def _audit_data(data) -> AuditResult:
    findings: list[Finding] = []
    eocd = _find_eocd(data)
    if eocd is None:
        return AuditResult(Verdict.UNREADABLE, [Finding("", "NO_EOCD", "end of central directory not found")])
    end = eocd + 22 + _u16(data, eocd + 20)
    if end < len(data):
        findings.append(Finding("", "TRAILING_DATA", f"{len(data) - end} bytes after EOCD"))
    disk, cd_disk, disk_count, count = (_u16(data, eocd + i) for i in (4, 6, 8, 10))
    size, cd_offset = _u32(data, eocd + 12), _u32(data, eocd + 16)
    maxed = count == U16_MAX or disk_count == U16_MAX or size == U32_MAX or cd_offset == U32_MAX
    if not maxed and (disk or cd_disk or disk_count != count):
        findings.append(Finding("", "MULTI_DISK_UNSUPPORTED", "multi-disk EOCD is unsupported"))
    cd_end = eocd
    # Some writers emit a ZIP64 EOCD record+locator even when no EOCD field
    # is maxed; parse it whenever the locator is present so the central
    # directory end and prefix shift are computed correctly.
    loc = eocd - 20
    if maxed or (loc >= 0 and _u32(data, loc) == ZIP64_LOCATOR_SIG):
        loc = eocd - 20
        if loc < 0 or _u32(data, loc) != ZIP64_LOCATOR_SIG:
            findings.append(Finding("", "BAD_ZIP64_EOCD", "missing ZIP64 EOCD locator"))
            return AuditResult(Verdict.INVALID, findings)
        if _u32(data, loc + 4) != 0 or _u32(data, loc + 16) != 1:
            findings.append(Finding("", "MULTI_DISK_UNSUPPORTED", "multi-disk ZIP64 locator is unsupported"))
        relative = _u64(data, loc + 8)
        # Locate the record by its required end at the locator; this also
        # determines the prefix shift before trusting its relative pointer.
        sig = struct.pack("<I", ZIP64_EOCD_SIG)
        scan_end = loc
        record = None
        while scan_end > 0:
            candidate = data.rfind(sig, 0, scan_end)
            if candidate < 0:
                break
            if candidate + 56 <= loc and _u64(data, candidate + 4) >= 44 and candidate + 12 + _u64(data, candidate + 4) == loc and candidate >= relative:
                record = candidate
                break
            scan_end = candidate
        if record is None:
            findings.append(Finding("", "BAD_ZIP64_EOCD", "missing or invalid ZIP64 EOCD record"))
            return AuditResult(Verdict.INVALID, findings)
        shift = record - relative
        z_disk, z_cd_disk = _u32(data, record + 16), _u32(data, record + 20)
        z_disk_count, z_count = _u64(data, record + 24), _u64(data, record + 32)
        z_size, z_offset = _u64(data, record + 40), _u64(data, record + 48)
        # Non-maxed EOCD fields must agree with the ZIP64 record.
        if (count != U16_MAX and count != z_count) or (size != U32_MAX and size != z_size) or (cd_offset != U32_MAX and cd_offset != z_offset):
            findings.append(Finding("", "BAD_ZIP64_EOCD", "ZIP64 EOCD disagrees with EOCD"))
            return AuditResult(Verdict.INVALID, findings)
        count, size, cd_offset = z_count, z_size, z_offset
        if z_disk or z_cd_disk or z_disk_count != count:
            findings.append(Finding("", "MULTI_DISK_UNSUPPORTED", "multi-disk ZIP64 EOCD is unsupported"))
        cd_end = record
        if cd_offset + size + shift != cd_end:
            findings.append(Finding("", "BAD_CD_OFFSET", "inconsistent ZIP64 directory offset or prefix"))
            return AuditResult(Verdict.INVALID, findings)
    else:
        shift = cd_end - size - cd_offset
        if shift < 0:
            findings.append(Finding("", "BAD_CD_OFFSET", "central directory offset exceeds its expected position"))
            return AuditResult(Verdict.INVALID, findings)
    offset = cd_offset + shift
    if offset > cd_end or cd_end > len(data):
        findings.append(Finding("", "BAD_CD_OFFSET", "central directory is outside the file"))
        return AuditResult(Verdict.INVALID, findings)
    for _ in range(count):
        cent = _read_central(data, offset, cd_end, findings)
        if cent is None:
            break
        offset = cent.end
        if cent.local_offset is None:
            continue
        local = _read_local(data, cent.local_offset + shift, findings)
        if local is None:
            continue
        _check_local_zip64(local, findings)
        if local.raw_name != cent.raw_name:
            findings.append(Finding(cent.name, "NAME_MISMATCH", "local and central names differ"))
        for label, local_size, central_size in (("compressed", local.compressed_size, cent.compressed_size), ("uncompressed", local.uncompressed_size, cent.uncompressed_size)):
            descriptor_zero = (local.flags | cent.flags) & 8 and local_size == 0
            if central_size is not None and local_size != U32_MAX and not descriptor_zero and local_size != central_size:
                findings.append(Finding(cent.name, "SIZE_MISMATCH", f"{label} size local={local_size} central={central_size}"))
    if offset != cd_end:
        findings.append(Finding("", "CD_SIZE_MISMATCH", f"parsed central directory ends at {offset}, expected {cd_end}"))
    return AuditResult(Verdict.INVALID if findings else Verdict.VALID, findings)


def audit_zip(path: str) -> AuditResult:
    """Audit one zip/wheel file. Returns VALID, INVALID, or UNREADABLE."""
    try:
        with open(path, "rb") as f:
            if not f.seek(0, 2):
                return _audit_data(b"")
            with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
                return _audit_data(data)
    except (OSError, ValueError) as e:
        return AuditResult(Verdict.UNREADABLE, [Finding("", "READ_ERROR", str(e))])
