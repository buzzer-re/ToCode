"""Go programs: the pclntab reader and the package/file layout of the export."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest

from test_exporter import FakeAnalyzer
from tocode.exporter import export_binary
from tocode.golang import go_package, read_go_info
from tocode.progress import Progress
from tocode.schema import (
    BinaryFacts,
    GoFunction,
    GoInfo,
    ProgramAnalysis,
    Routine,
    Segment,
)

GO = shutil.which("go") or ""


def _routine(address: int, name: str) -> Routine:
    return Routine(address, name, 16, None, None, False, 0, 0, 0, 0, 0)


@pytest.mark.parametrize(
    ("symbol", "package"),
    [
        ("main.main", "main"),
        ("main.(*Server).Serve", "main"),
        ("main.main.func1.1", "main"),
        ("net/http.(*Server).Serve", "net/http"),
        ("github.com/spf13/cobra.(*Command).Execute", "github.com/spf13/cobra"),
        ("gopkg.in/yaml%2ev3.Unmarshal", "gopkg.in/yaml.v3"),
        ("go.uber.org/zap.New", "go.uber.org/zap"),
        ("go/ast.Walk", "go/ast"),
        ("slices.Sort[go.shape.[]*net/http.Request]", "slices"),
        ("type:.eq.main.T", None),
        ("type..eq.[2]interface {}", None),
        ("go:buildid", None),
        ("go.buildid", None),
        ("_cgo_init", None),
    ],
)
def test_go_package_follows_the_linker_naming(symbol: str, package: str | None) -> None:
    assert go_package(symbol) == package


_PROGRAM = {
    "go.mod": "module example.com/app\n\ngo 1.21\n",
    "main.go": (
        "package main\n\n"
        'import (\n\t"fmt"\n\t"os"\n\n\t"example.com/app/internal/util"\n)\n\n'
        "type Server struct{ name string }\n\n"
        'func (s *Server) Serve() string { return "serving " + s.name }\n\n'
        "func main() {\n"
        "\ts := &Server{name: os.Args[0]}\n"
        "\tfmt.Println(s.Serve(), util.Sum(len(os.Args), 3))\n"
        "}\n"
    ),
    "internal/util/util.go": (
        "package util\n\n//go:noinline\nfunc Sum(a, b int) int { return a*7 + b }\n"
    ),
}


@pytest.fixture(scope="module")
def go_builds(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    if not GO:
        pytest.skip("needs the Go toolchain")
    root = tmp_path_factory.mktemp("goapp")
    for relative, text in _PROGRAM.items():
        (root / relative).parent.mkdir(parents=True, exist_ok=True)
        (root / relative).write_text(text)
    builds: dict[str, Path] = {}
    for label, goos, goarch, flags in (
        ("elf-stripped", "linux", "amd64", ["-ldflags=-s -w"]),
        ("elf-big-endian", "linux", "mips", []),
        ("pe", "windows", "amd64", []),
        ("macho", "darwin", "arm64", []),
    ):
        out = root / f"app-{label}"
        subprocess.run(
            [GO, "build", *flags, "-o", str(out), "."],
            cwd=root,
            env={**os.environ, "GOOS": goos, "GOARCH": goarch, "CGO_ENABLED": "0"},
            check=True,
            capture_output=True,
        )
        builds[label] = out
    return builds


def _symbols(binary: Path) -> dict[int, set[str]]:
    """Function symbols as Go's own tool lists them (unstripped builds only)."""
    out = subprocess.run(
        [GO, "tool", "nm", str(binary)], capture_output=True, text=True, check=True
    ).stdout
    symbols: dict[int, set[str]] = {}
    for line in out.splitlines():
        parts = line.split(maxsplit=2)
        if len(parts) == 3 and parts[1] in ("T", "t"):
            symbols.setdefault(int(parts[0], 16), set()).add(parts[2])
    return symbols


@pytest.mark.parametrize("label", ["elf-big-endian", "pe", "macho"])
def test_pclntab_names_every_function_whatever_the_format(
    go_builds: dict[str, Path], label: str
) -> None:
    binary = go_builds[label]
    symbols = _symbols(binary)
    by_name = {name: address for address, names in symbols.items() for name in names}
    # The backend's view: functions named its own way (IDA flattens Go names)
    # and one unnamed data section holding the whole file, so the table must
    # be found by its header and placed by the text section.
    routines = {
        address: _routine(address, min(names).replace(".", "_").replace("/", "_"))
        for address, names in symbols.items()
    }
    data = binary.read_bytes()
    segments = [
        Segment("text", 0x10, 0x10, "code", "r-x", 0, by_name["runtime.text"]),
        Segment("blob", len(data), len(data), "data", "r--", 0, 0x7FFF0000),
    ]
    info = read_go_info(
        segments, routines, lambda seg: data if seg.name == "blob" else None
    )

    assert info is not None
    main = info.functions[by_name["main.main"]]
    assert (main.name, main.package, main.line) == ("main.main", "main", 14)
    assert main.file is not None and main.file.endswith("main.go")
    util = info.functions[by_name["example.com/app/internal/util.Sum"]]
    assert util.package == "example.com/app/internal/util"
    assert util.file is not None and util.file.endswith("internal/util/util.go")
    # Every Go function the symbol table names, the pclntab names the same way
    # (the symbol table adds an ABI suffix to assembly functions, and Mach-O a
    # leading underscore to C-style names).
    named = {
        address: {name.removesuffix(".abi0") for name in names}
        for address, names in symbols.items()
        if address in info.functions and any(go_package(name) for name in names)
    }
    assert len(named) > 1000
    assert all(
        {info.functions[a].name, "_" + info.functions[a].name} & names
        for a, names in named.items()
    )


def test_stripped_binary_still_has_its_go_names(go_builds: dict[str, Path]) -> None:
    data = go_builds["elf-stripped"].read_bytes()
    start = data.find(b"\xf1\xff\xff\xff\x00\x00")
    assert start > 0
    # Without symbols the backend names everything sub_*; the section name is
    # the hint that this is a Go program.
    size = len(data) - start
    info = read_go_info(
        [
            Segment(".gopclntab", size, size, "data", "r--", start, 0x500000),
            Segment(".text", 0x10, 0x10, "code", "r-x", 0x1000, 0x401000),
        ],
        {
            0x401000: _routine(0x401000, "sub_401000"),
            # A decompiler that split the first function after its prologue.
            0x401008: _routine(0x401008, "sub_401008"),
        },
        lambda seg: data[seg.paddr : seg.paddr + seg.size],
    )
    assert info is not None
    assert info.version == "1.20"
    names = {record.name for record in info.functions.values()}
    assert {"main.main", "example.com/app/internal/util.Sum", "runtime.main"} <= names
    first, inside = info.functions[0x401000], info.functions[0x401008]
    assert inside.name == f"{first.name}+0x8"
    assert (inside.package, inside.file) == (first.package, first.file)


def test_non_go_programs_are_not_scanned() -> None:
    reads: list[str] = []

    def read(segment: Segment) -> bytes:
        reads.append(segment.name)
        return b""

    info = read_go_info(
        [Segment(".rodata", 64, 64, "data", "r--", 0, 0x1000)],
        {0x2000: _routine(0x2000, "main")},
        read,
    )
    assert info is None and reads == []


def test_go_export_mirrors_packages_and_source_files(tmp_path: Path) -> None:
    binary = tmp_path / "app"
    binary.write_bytes(b"\x7fELF" + b"\x00" * 256)
    names = {
        0x1000: ("main_main", "main.main", "/src/app/main.go"),
        0x1010: ("main__ptr_Server_Serve", "main.(*Server).Serve", "/src/app/main.go"),
        0x1020: (
            "util_Sum",
            "example.com/app/internal/util.Sum",
            "/src/app/internal/util/util.go",
        ),
        0x1030: (
            "yaml_Unmarshal",
            "gopkg.in/yaml%2ev3.Unmarshal",
            "/mod/yaml.v3/yaml.go",
        ),
        0x1040: ("big_addVV", "math/big.addVV", "/go/src/math/big/arith.go"),
        0x1050: ("big_addVV_abi0", "math/big.addVV.abi0", "/go/src/math/big/arith.s"),
        0x1060: ("runtime_main", "runtime.main", None),
        0x1070: ("type_eq_main_T", "type:.eq.main.T", "<autogenerated>"),
    }
    routines = {
        address: _routine(address, name) for address, (name, _, _) in names.items()
    }
    routines[0x2000] = _routine(0x2000, "x_cgo_init")  # C code inside the Go program
    go = GoInfo(
        version="1.20",
        functions={
            address: GoFunction(go_name, go_package(go_name), file, 7)
            for address, (_, go_name, file) in names.items()
        },
    )
    addresses = sorted(routines)
    analysis = ProgramAnalysis(
        binary=BinaryFacts(binary, "x86", 64, 0x1000, "linux", "elf", "EXEC", [0x1000]),
        segments=[Segment(".text", 0x2000, 0x2000, "code", "r-x", 0, 0x1000)],
        routines=routines,
        imports={},
        exports=[],
        symbols=[],
        relocations=[],
        strings=[],
        flags=[],
        callees={a: [] for a in addresses},
        callers={a: [] for a in addresses},
        import_calls={a: [] for a in addresses},
        roots=[0x1000],
        thunks=set(),
        go=go,
    )

    summary = export_binary(
        FakeAnalyzer(analysis),  # type: ignore[arg-type]
        out_dir=tmp_path / "export",
        progress=Progress(enabled=False),
        jobs=None,
        tree=False,
    )
    raw = summary.root_dir / "src" / "raw"
    files = {path.relative_to(raw).as_posix() for path in raw.rglob("*.c")}
    assert {f for f in files if not f.startswith("native/")} == {
        "main/main.c",
        "example.com/app/internal/util/util.c",
        "gopkg.in/yaml.v3/yaml.c",
        # arith.go and arith.s would both be arith.c: the extension tells them apart.
        "math/big/arith_go.c",
        "math/big/arith_s.c",
        "runtime/runtime_nofile.c",
    }
    # Compiler-generated and C functions keep the cluster layout, under native/.
    others = {f for f in files if f.startswith("native/")}
    assert others and all(f.startswith("native/app/") for f in others)
    main_c = (raw / "main" / "main.c").read_text()
    assert "main_main" in main_c and "main__ptr_Server_Serve" in main_c

    functions = json.loads((summary.root_dir / "functions.json").read_text())
    by_name = {row["name"]: row for row in functions["functions"]}
    assert by_name["main__ptr_Server_Serve"]["go_name"] == "main.(*Server).Serve"
    assert by_name["yaml_Unmarshal"]["go_package"] == "gopkg.in/yaml.v3"
    assert "go_name" not in by_name["x_cgo_init"]
    agents = (summary.root_dir / "AGENTS.md").read_text()
    assert "## Go Program" in agents and "src/raw/native/" in agents
