from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import re

from .schema import Cluster, ProgramAnalysis


_IDENT_BAD = re.compile(r"[^0-9A-Za-z_]")
_ANSI = re.compile(r"\x1B\[[0-?]*[ -/]*[@-~]")


def clean_path_component(value: str) -> str:
    parts: list[str] = []
    just_inserted_sep = False
    for ch in value:
        if ch.isascii() and (ch.isalnum() or ch == "_"):
            parts.append(ch)
            just_inserted_sep = False
        elif not just_inserted_sep:
            parts.append("_")
            just_inserted_sep = True
    return "".join(parts).strip("_") or "unnamed"


def clean_folder_component(value: str) -> str:
    """A folder name kept close to the original: dots and dashes survive, so
    ``github.com`` or ``yaml.v3`` stay as written (never ``.``/``..``)."""
    cleaned = re.sub(r"[^0-9A-Za-z_.-]+", "_", value).strip("._")
    if not cleaned or len(cleaned) > MAX_NAME_COMPONENT:
        return bounded_path_component(value)
    return cleaned


# Filesystems cap a name at 255 bytes; leave room for prefixes and suffixes
# such as "<address>_" and ".json.<random>.tmp".
MAX_NAME_COMPONENT = 120


def bounded_path_component(value: str, limit: int = MAX_NAME_COMPONENT) -> str:
    """``clean_path_component`` capped at ``limit`` chars, kept unique by a hash.

    Mangled names (NativeAOT generics, C++ templates) can run to hundreds of
    characters, longer than a single path component may be.
    """
    cleaned = clean_path_component(value)
    if len(cleaned) <= limit:
        return cleaned
    digest = hashlib.sha1(value.encode("utf-8", "surrogatepass")).hexdigest()[:10]
    return f"{cleaned[: limit - 11]}_{digest}"


def clean_c_identifier(value: str) -> str:
    text = _IDENT_BAD.sub("_", value)
    if not re.search(r"[0-9A-Za-z_]", text):
        return "unnamed"
    return f"fn_{text}" if text[0].isdigit() else text


def default_output_name(binary: Path) -> str:
    return f"{clean_path_component(binary.stem or 'binary')}_decompiler"


def c_file_name(cluster: Cluster) -> str:
    if cluster.file_base:
        return f"{bounded_path_component(cluster.file_base)}.c"
    if cluster.root == SHARED_CLUSTER_ID:
        return "utils.c"
    return f"cluster_{cluster.root:016x}.c"


def asm_file_name(cluster: Cluster) -> str:
    return c_file_name(cluster).removesuffix(".c") + ".asm"


def summary_file_name(cluster: Cluster) -> str:
    return c_file_name(cluster).removesuffix(".c") + ".summary"


SHARED_CLUSTER_ID = 0xFFFFFFFFFFFFFFFF


class _Allocator:
    def __init__(self) -> None:
        self.used: set[str] = set()

    def claim(self, raw: str | None, fallback: str) -> str:
        base = clean_c_identifier(raw or "")
        if base == "unnamed":
            base = clean_c_identifier(fallback)
        name = base
        if name not in self.used:
            self.used.add(name)
            return name
        suffix = clean_c_identifier(fallback)
        name = f"{base}_{suffix}" if suffix != base else f"{base}_dup"
        while name in self.used:
            name = f"{name}_dup"
        self.used.add(name)
        return name


@dataclass(slots=True)
class NameBook:
    functions: dict[int, str]
    imports: dict[int, str]
    aliases: dict[str, str]
    _pattern: re.Pattern[str] | None = field(default=None, init=False, repr=False)

    def __post_init__(self) -> None:
        keys = sorted(
            (k for k, v in self.aliases.items() if k and k != v), key=len, reverse=True
        )
        if keys:
            joined = "|".join(re.escape(key) for key in keys)
            self._pattern = re.compile(
                rf"(?<![0-9A-Za-z_])(?:{joined})(?![0-9A-Za-z_])"
            )

    def function_name(self, address: int, fallback: str) -> str:
        return self.functions.get(address, clean_c_identifier(fallback))

    def import_name(self, address: int, fallback: str) -> str:
        return self.imports.get(address, clean_c_identifier(fallback))

    def rewrite(self, text: str) -> str:
        stripped = _ANSI.sub("", text)
        if self._pattern is None:
            return stripped
        return self._pattern.sub(lambda match: self.aliases[match.group(0)], stripped)


def build_name_book(analysis: ProgramAnalysis) -> NameBook:
    allocator = _Allocator()
    function_names: dict[int, str] = {}
    import_names: dict[int, str] = {}
    aliases: dict[str, str] = {}

    for address, routine in sorted(analysis.routines.items()):
        if routine.imported:
            continue
        c_name = allocator.claim(routine.name, f"sub_{address:x}")
        function_names[address] = c_name
        _alias(aliases, c_name, routine.name)

    for address, imported in sorted(analysis.imports.items()):
        c_name = allocator.claim(imported.name, f"imp_{address:x}")
        import_names[address] = c_name
        _alias(
            aliases,
            c_name,
            imported.name,
            f"sym.imp.{imported.name}",
            f"loc.imp.{imported.name}",
        )

    for symbol in sorted(
        analysis.symbols, key=lambda s: (s.vaddr, s.name, s.flag_name)
    ):
        existing = function_names.get(symbol.vaddr) or import_names.get(symbol.vaddr)
        if existing is None:
            c_name = allocator.claim(
                symbol.flag_name or symbol.real_name or symbol.name,
                f"sym_{symbol.vaddr:x}",
            )
        else:
            c_name = existing
        _alias(aliases, c_name, symbol.name, symbol.flag_name, symbol.real_name)

    for relocation in sorted(analysis.relocations, key=lambda r: (r.vaddr, r.name)):
        raw = relocation.name or f"reloc_{relocation.vaddr:x}"
        c_name = allocator.claim(f"reloc_{raw}", f"reloc_{relocation.vaddr:x}")
        _alias(aliases, c_name, raw, f"reloc.{raw}")

    for flag in sorted(analysis.flags, key=lambda f: (f.offset, f.name)):
        existing = function_names.get(flag.offset) or import_names.get(flag.offset)
        if existing is None:
            c_name = allocator.claim(
                flag.name or flag.real_name, f"flag_{flag.offset:x}"
            )
        else:
            c_name = existing
        _alias(aliases, c_name, flag.name, flag.real_name)

    return NameBook(function_names, import_names, aliases)


def normalize_source(text: str, names: NameBook) -> str:
    lines = names.rewrite(text).splitlines()
    while lines and not lines[0].strip():
        lines.pop(0)
    while lines and _warning(lines[0]):
        lines.pop(0)
        while lines and not lines[0].strip():
            lines.pop(0)
    return "\n".join(lines).rstrip()


def _alias(target: dict[str, str], canonical: str, *raw_names: str | None) -> None:
    for raw in raw_names:
        if raw:
            target.setdefault(raw, canonical)


def _warning(line: str) -> bool:
    value = line.strip()
    return value.startswith("//WARNING:") or value.startswith("WARNING:")
