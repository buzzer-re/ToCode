"""Go programs: each function's real name, package and source file.

Every Go binary carries the runtime's function table (``pclntab``: entry,
name, source file and line of every function), stripped or not. Decompilers
show those names their own way (IDA: ``main_main``,
``net_http__ptr_Server_Serve``), which loses the package boundary, so the
table is read from the binary itself: the export then groups functions by Go
package and original file whatever backend made the database.

Layouts: Go 1.2-1.15 (magic ``0xfffffffb``), 1.16-1.17 (``0xfffffffa``),
1.18-1.19 (``0xfffffff0``) and 1.20+ (``0xfffffff1``).
"""

from __future__ import annotations

from bisect import bisect_right
from collections.abc import Callable, Iterable
from dataclasses import dataclass
import re
import struct

from .schema import GoFunction, GoInfo, Routine, Segment

_VERSIONS = {
    0xFFFFFFFB: "1.2",
    0xFFFFFFFA: "1.16",
    0xFFFFFFF0: "1.18",
    0xFFFFFFF1: "1.20",
}
_MAGIC = re.compile(
    rb"(?:[\xf0\xf1\xfa\xfb]\xff\xff\xff|\xff\xff\xff[\xf0\xf1\xfa\xfb])"
    rb"\x00\x00[\x01\x02\x04][\x04\x08]"
)
# A Go program names its sections, its runtime functions, or carries strings
# in a way that says so; without one of these hints no section is scanned.
_GO_SECTION = re.compile(
    r"gopclntab|go\.buildinfo|gosymtab|go\.buildid|noptrdata", re.I
)
_GO_FUNCTION = re.compile(
    r"runtime[._](?:morestack|goexit|rt0_go|gcWriteBarrier)|^_?rt0_"
)
_GO_STRINGS = ("Go buildinf:", "Go build ID:", "runtime.morestack")
# Larger sections are not scanned for a table without a name (a Go table
# lives in a read-only data section of a few MiB to some hundred MiB).
_MAX_SCAN_BYTES = 512 << 20
_ESCAPE = re.compile(r"%([0-9A-Fa-f]{2})")


@dataclass(slots=True)
class _Table:
    version: str
    # Go 1.18+: entries are offsets from this text start; older: addresses.
    text_start: int | None
    entries: list[tuple[int, str, str | None, int | None]]


def go_package(symbol: str) -> str | None:
    """The import path of the package a Go symbol belongs to.

    ``net/http.(*Server).Serve`` -> ``net/http``; ``gopkg.in/yaml%2ev3.Unmarshal``
    -> ``gopkg.in/yaml.v3`` (the linker escapes dots in the last path element);
    ``slices.Sort[go.shape.[]*net/http.Request]`` -> ``slices``. Compiler
    generated symbols (``type:.eq.T``, ``go:buildid``) have none.
    """
    if symbol.startswith(("type:", "type.", "go:")):
        return None
    head = symbol.split("[", 1)[0]
    if head.startswith("go.") and "/" not in head:
        return None
    dot = head.find(".", head.rfind("/") + 1)
    if dot <= 0:
        return None
    return _ESCAPE.sub(lambda match: chr(int(match.group(1), 16)), head[:dot])


def read_go_info(
    segments: list[Segment],
    routines: dict[int, Routine],
    read: Callable[[Segment], bytes | None],
    strings: Iterable[str] = (),
) -> GoInfo | None:
    """Find and decode the pclntab; ``None`` when this is not a Go program.

    ``read(segment)`` returns a section's bytes. Entries are mapped onto the
    backend's function starts, whatever base the database was loaded at.
    Sections are only read when section names, function names, or
    ``strings`` hint at Go (a stripped PE has nothing but its strings).
    """
    hinted = (
        any(_GO_SECTION.search(segment.name) for segment in segments)
        or any(_GO_FUNCTION.search(routine.name) for routine in routines.values())
        or any(marker in value for value in strings for marker in _GO_STRINGS)
    )
    if not hinted:
        return None
    table = _find_table(segments, read)
    if table is None:
        return None
    text = next(
        (
            segment.vaddr
            for segment in segments
            if segment.name.lower().endswith((".text", "__text"))
            or segment.name.lower() == "text"
        ),
        None,
    )
    functions = _place(table, text, routines)
    if not functions:
        return None
    return GoInfo(version=table.version, functions=functions)


def _find_table(
    segments: list[Segment], read: Callable[[Segment], bytes | None]
) -> _Table | None:
    named = [s for s in segments if s.name.lower().endswith("gopclntab") and s.size > 0]
    for segment in named:
        data = read(segment)
        table = parse_pclntab(data, 0) if data else None
        if table is not None:
            return table
    # PE, and some stripped or externally linked binaries: the table sits
    # inside a read-only data section; find it by its header.
    for segment in segments:
        if (
            segment in named
            or segment.executable
            or not 16 <= segment.size <= _MAX_SCAN_BYTES
        ):
            continue
        data = read(segment)
        if not data:
            continue
        for match in _MAGIC.finditer(data):
            table = parse_pclntab(data, match.start())
            if table is not None:
                return table
    return None


def _place(
    table: _Table, text: int | None, routines: dict[int, Routine]
) -> dict[int, GoFunction]:
    """Pick the base that lands the most entries on known function starts.

    A backend function that starts inside a Go function (a decompiler that
    split it after the stack check, say) belongs to that function's package
    and file, named ``<go name>+0x<offset>``.
    """
    raw = [entry for entry, *_ in table.entries]
    if table.text_start is not None:
        bases = [table.text_start] + ([text] if text is not None else [])
    else:
        bases = [0] + ([text - min(raw)] if text is not None and raw else [])
    best, score = 0, 0
    for base in dict.fromkeys(bases):
        hits = sum(1 for entry in raw if base + entry in routines)
        if hits > score:
            best, score = base, hits
    if score == 0:
        return {}
    placed = {
        best + entry: GoFunction(
            name=name, package=go_package(name), file=file, line=line
        )
        for entry, name, file, line in table.entries
    }
    starts = sorted(placed)
    for address in routines:
        if address in placed:
            continue
        index = bisect_right(starts, address) - 1
        # The last entry has no known end; nothing is placed past it.
        if index < 0 or index + 1 >= len(starts):
            continue
        owner = placed[starts[index]]
        placed[address] = GoFunction(
            name=f"{owner.name}+0x{address - starts[index]:x}",
            package=owner.package,
            file=owner.file,
            line=None,
        )
    return placed


def parse_pclntab(data: bytes, offset: int) -> _Table | None:
    """Decode the table whose header starts at ``data[offset]``."""
    try:
        return _parse(data, offset)
    except (struct.error, IndexError, ValueError):
        return None


def _parse(data: bytes, base: int) -> _Table | None:
    order = None
    for candidate in ("<", ">"):
        if struct.unpack_from(candidate + "I", data, base)[0] in _VERSIONS:
            order = candidate
            break
    if order is None:
        return None
    version = _VERSIONS[struct.unpack_from(order + "I", data, base)[0]]
    if data[base + 4] or data[base + 5]:
        return None
    min_lc, ptr = data[base + 6], data[base + 7]
    if min_lc not in (1, 2, 4) or ptr not in (4, 8):
        return None
    word = struct.Struct(order + ("Q" if ptr == 8 else "I"))
    u32 = struct.Struct(order + "I")
    i32 = struct.Struct(order + "i")

    def header(index: int) -> int:
        return word.unpack_from(data, base + 8 + index * ptr)[0]

    def cstring(start: int) -> str:
        end = data.index(b"\0", start)
        return data[start:end].decode("utf-8", "replace")

    nfunc = header(0)
    if not 0 < nfunc <= len(data) // 8:
        return None
    entries: list[tuple[int, str, str | None, int | None]] = []
    text_start: int | None = None
    if version == "1.2":
        functab = base + 8 + ptr
        nfiletab_at = functab + (2 * nfunc + 1) * ptr
        filetab = base + u32.unpack_from(data, nfiletab_at)[0]
        nfiles = u32.unpack_from(data, filetab)[0]
        for index in range(nfunc):
            entry = word.unpack_from(data, functab + 2 * ptr * index)[0]
            func = base + word.unpack_from(data, functab + 2 * ptr * index + ptr)[0]
            name = cstring(base + i32.unpack_from(data, func + ptr)[0])
            pcfile = u32.unpack_from(data, func + ptr + 16)[0]
            pcln = u32.unpack_from(data, func + ptr + 20)[0]
            file = None
            number = _first_value(data, base + pcfile) if pcfile else None
            if number is not None and 0 < number < nfiles:
                file = cstring(base + u32.unpack_from(data, filetab + 4 * number)[0])
            line = _first_value(data, base + pcln) if pcln else None
            entries.append((entry, name, file, line if line and line > 0 else None))
        return _Table(version, None, entries)

    if version == "1.16":
        fields = [header(i) for i in range(7)]
        funcnames, cutab, filetab, pctab, pcln_table = fields[2:]
    else:
        fields = [header(i) for i in range(8)]
        text_start = fields[2]
        funcnames, cutab, filetab, pctab, pcln_table = fields[3:]
    functab = base + pcln_table
    # Go 1.18+: (uint32 entry offset, uint32 func offset) pairs and a uint32
    # entry field; 1.16: uintptr pairs and a uintptr entry field.
    pair, field = (8, 4) if text_start is not None else (2 * ptr, ptr)
    for index in range(nfunc):
        if text_start is not None:
            entry = u32.unpack_from(data, functab + pair * index)[0]
            func = functab + u32.unpack_from(data, functab + pair * index + 4)[0]
        else:
            entry = word.unpack_from(data, functab + pair * index)[0]
            func = functab + word.unpack_from(data, functab + pair * index + ptr)[0]
        name = cstring(base + funcnames + i32.unpack_from(data, func + field)[0])
        pcfile = u32.unpack_from(data, func + field + 16)[0]
        pcln = u32.unpack_from(data, func + field + 20)[0]
        cu = u32.unpack_from(data, func + field + 28)[0]
        file = None
        number = _first_value(data, base + pctab + pcfile) if pcfile else None
        if number is not None and number >= 0:
            offset = u32.unpack_from(data, base + cutab + 4 * (cu + number))[0]
            if offset != 0xFFFFFFFF:
                file = cstring(base + filetab + offset)
        line = _first_value(data, base + pctab + pcln) if pcln else None
        entries.append((entry, name, file, line if line and line > 0 else None))
    return _Table(version, text_start, entries)


def _first_value(data: bytes, offset: int) -> int:
    """The value a pc-value table gives at the function entry."""
    value, shift = 0, 0
    while True:
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            break
        shift += 7
    delta = -((value >> 1) + 1) if value & 1 else value >> 1
    return -1 + delta
