#!/usr/bin/env python3
"""Generate <module>.mod.c or validate a built .ko."""

import argparse
import dataclasses
import pathlib
import re
import struct
import subprocess
import sys

# ELF64 header and section constants for AArch64 relocatable kernel modules.
ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
ET_REL = 1
EM_AARCH64 = 183
ELF64_EHDR = struct.Struct("<16sHHIQQQIHHHHHH")
ELF64_SHDR = struct.Struct("<IIQQQQIIQQ")
ELF64_SYM = struct.Struct("<IBBHQQ")
ELF64_RELA = struct.Struct("<QQq")

SHT_NOBITS = 8
SHN_UNDEF = 0
R_AARCH64_ABS64 = 257

# Linux kernel module metadata constants.
MODVERSION_INFO = struct.Struct("<Q56s")
# offsetof(struct module, name) on 64-bit Linux (after state and list_head).
MODULE_NAME_OFFSET = 0x18
MODULE_NAME_LEN = 56
LINUX_ELFNOTE_LTO_INFO = 0x101
NT_GNU_PROPERTY_TYPE_0 = 5
GNU_PROPERTY_AARCH64_FEATURE_1_AND = 0xC0000000
AARCH64_FEATURE_BITS = {
    "bti": 1 << 0,  # GNU_PROPERTY_AARCH64_FEATURE_1_BTI
    "pac": 1 << 1,  # GNU_PROPERTY_AARCH64_FEATURE_1_PAC
}

BASE_REQUIRED_SECTIONS = (
    ".text",
    ".init.text",
    ".modinfo",
    ".gnu.linkonce.this_module",
    ".rela.gnu.linkonce.this_module",
    "__versions",
    ".note.Linux",
    ".note.gnu.build-id",
    ".note.gnu.property",
    ".plt",
    ".init.plt",
    ".symtab",
)
BASE_FORBIDDEN_SECTIONS = (".llvmbc", ".llvmcmd")


@dataclasses.dataclass(frozen=True)
class ElfSection:
    sh_type: int
    offset: int
    size: int
    link: int
    addralign: int


@dataclasses.dataclass(frozen=True)
class ElfSymbol:
    name: str
    shndx: int
    value: int


def parse_int(value: str) -> int:
    """Parse a decimal or 0x-prefixed integer CLI argument."""
    return int(value, 0)


def parse_name_int(spec: str) -> tuple[str, int]:
    """Parse a NAME=VALUE CLI argument where VALUE may be decimal or hex."""
    if "=" not in spec:
        raise argparse.ArgumentTypeError(f"expected NAME=VALUE, got {spec!r}")
    name, raw_val = spec.split("=", 1)
    name = name.strip()
    if not name:
        raise argparse.ArgumentTypeError(f"empty symbol name in {spec!r}")
    try:
        return name, int(raw_val.strip(), 0)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"invalid integer in {spec!r}: {exc}"
        ) from exc


def load_symvers(path: pathlib.Path) -> dict[str, tuple[str, str]]:
    """Map exported symbol name to (crc_hex, namespace)."""
    table: dict[str, tuple[str, str]] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        fields = line.split("\t")
        if len(fields) < 4:
            continue
        crc_hex = fields[0].strip()
        symbol = fields[1].strip()
        namespace = fields[4].strip() if len(fields) >= 5 else ""
        table[symbol] = (crc_hex, namespace)
    return table


def read_undefined_symbols(nm_tool: str, obj_path: pathlib.Path) -> list[str]:
    """Return sorted undefined symbols referenced by obj_path."""
    output = subprocess.check_output([nm_tool, "-u", str(obj_path)], text=True)
    symbols = {
        parts[-1]
        for raw_line in output.splitlines()
        if (parts := raw_line.split()) and parts[-1] != "__this_module"
    }
    return sorted(symbols)


def generate_mod_c(
    obj_path: pathlib.Path,
    symvers_path: pathlib.Path,
    nm_tool: str,
    out_path: pathlib.Path,
) -> int:
    """Write <module>.mod.c matching the kernel CONFIG_MODVERSIONS layout."""
    symvers = load_symvers(symvers_path)
    undef_syms = read_undefined_symbols(nm_tool, obj_path)

    # module_layout must always be included for check_modstruct_version().
    versioned = ["module_layout"] + [
        sym for sym in undef_syms if sym != "module_layout"
    ]

    missing = [sym for sym in versioned if sym not in symvers]
    if missing:
        for sym in missing:
            print(
                f"[-] Missing symbol CRC in {symvers_path}: {sym}",
                file=sys.stderr,
            )
        return 1

    entries: list[str] = []
    namespaces: set[str] = set()
    for sym in versioned:
        crc_hex, namespace = symvers[sym]
        entries.append(f'\t{{ {crc_hex}, "{sym}" }},')
        if namespace:
            namespaces.add(namespace)

    ns_lines = [f"MODULE_IMPORT_NS({ns});" for ns in sorted(namespaces)]
    lines = [
        "// SPDX-License-Identifier: GPL-2.0",
        "#include <linux/module.h>",
        "#define INCLUDE_VERMAGIC",
        "#include <linux/build-salt.h>",
        "#include <linux/elfnote-lto.h>",
        "#include <linux/vermagic.h>",
        "",
        "BUILD_SALT;",
        "BUILD_LTO_INFO;",
        "",
        "MODULE_INFO(vermagic, VERMAGIC_STRING);",
        "MODULE_INFO(name, KBUILD_MODNAME);",
        "",
        "__visible struct module __this_module",
        '__section(".gnu.linkonce.this_module") = {',
        "\t.name = KBUILD_MODNAME,",
        "\t.init = init_module,",
        "\t.arch = MODULE_ARCH_INIT,",
        "};",
        "",
        "#ifdef CONFIG_MODVERSIONS",
        "static const struct modversion_info ____versions[]",
        '__used __section("__versions") = {',
        *entries,
        "};",
        "#endif",
        "",
        'MODULE_INFO(depends, "");',
        *ns_lines,
        "",
    ]
    out_path.write_text("\n".join(lines), encoding="utf-8")
    return 0


def read_cstr(table: bytes, offset: int) -> str:
    """Read a NUL-terminated ASCII/UTF-8 string from an ELF string table."""
    if offset < 0 or offset >= len(table):
        raise ValueError(f"string table offset 0x{offset:x} out of range")
    end = table.find(b"\x00", offset)
    if end < 0:
        raise ValueError(f"unterminated string at offset 0x{offset:x}")
    return table[offset:end].decode("utf-8", errors="replace")


def align_up(value: int, alignment: int) -> int:
    """Round value up to a multiple of alignment (power of two)."""
    return (value + alignment - 1) & ~(alignment - 1)


def parse_elf64_rel(
    raw: bytes,
) -> tuple[list[ElfSection], dict[str, ElfSection]]:
    """Parse an AArch64 little-endian ELF64 ET_REL header and section table."""
    if len(raw) < ELF64_EHDR.size:
        raise ValueError(f"file too small for ELF64 header ({len(raw)} B)")
    ehdr = ELF64_EHDR.unpack_from(raw, 0)
    ident, e_type, e_machine = ehdr[0], ehdr[1], ehdr[2]
    e_shoff, e_shentsize, e_shnum, e_shstrndx = (
        ehdr[6],
        ehdr[11],
        ehdr[12],
        ehdr[13],
    )
    if ident[:4] != ELF_MAGIC:
        raise ValueError("not an ELF file (possible unlinked LLVM bitcode)")
    if ident[4] != ELFCLASS64 or ident[5] != ELFDATA2LSB:
        raise ValueError(
            f"expected little-endian ELF64 (class: {ident[4]}, data:"
            f" {ident[5]})"
        )
    if e_type != ET_REL or e_machine != EM_AARCH64:
        raise ValueError(
            f"expected ET_REL/EM_AARCH64, got type {e_type}, machine"
            f" {e_machine}"
        )
    if e_shentsize != ELF64_SHDR.size or e_shnum == 0:
        raise ValueError(
            f"invalid section header table (shentsize: {e_shentsize}, shnum:"
            f" {e_shnum})"
        )
    if e_shoff == 0 or e_shoff + e_shnum * e_shentsize > len(raw):
        raise ValueError("section header table extends past end of file")
    if e_shstrndx >= e_shnum:
        raise ValueError(f"e_shstrndx {e_shstrndx} out of range ({e_shnum})")

    raw_shdrs = list(
        ELF64_SHDR.iter_unpack(
            raw[e_shoff : e_shoff + e_shnum * ELF64_SHDR.size]
        )
    )
    shstr_off, shstr_size = raw_shdrs[e_shstrndx][4], raw_shdrs[e_shstrndx][5]
    if shstr_off + shstr_size > len(raw):
        raise ValueError(".shstrtab extends past end of file")
    shstrtab = raw[shstr_off : shstr_off + shstr_size]

    sections: list[ElfSection] = []
    by_name: dict[str, ElfSection] = {}
    for hdr in raw_shdrs:
        name = read_cstr(shstrtab, hdr[0])
        sec = ElfSection(
            sh_type=hdr[1],
            offset=hdr[4],
            size=hdr[5],
            link=hdr[6],
            addralign=hdr[8],
        )
        if sec.sh_type != SHT_NOBITS and sec.offset + sec.size > len(raw):
            raise ValueError(f"section {name!r} extends past end of file")
        sections.append(sec)
        if name:
            by_name[name] = sec
    return sections, by_name


def section_bytes(raw: bytes, sec: ElfSection) -> bytes:
    """Return the raw payload bytes of a non-NOBITS ELF section."""
    if sec.sh_type == SHT_NOBITS:
        return b""
    return raw[sec.offset : sec.offset + sec.size]


def parse_symbols(
    raw: bytes, sections: list[ElfSection], symtab: ElfSection
) -> list[ElfSymbol]:
    """Parse all Elf64_Sym entries in symtab."""
    if symtab.size % ELF64_SYM.size != 0:
        raise ValueError(
            f".symtab size {symtab.size} is not a multiple of {ELF64_SYM.size}"
        )
    if symtab.link >= len(sections):
        raise ValueError(f".symtab sh_link {symtab.link} out of range")
    strtab = section_bytes(raw, sections[symtab.link])
    return [
        ElfSymbol(read_cstr(strtab, st_name), st_shndx, st_value)
        for st_name, _, _, st_shndx, st_value, _ in ELF64_SYM.iter_unpack(
            section_bytes(raw, symtab)
        )
    ]


def parse_elf_notes(
    data: bytes, alignment: int
) -> list[tuple[str, int, bytes]]:
    """Parse ELF note records aligned to 4 or 8 bytes."""
    notes: list[tuple[str, int, bytes]] = []
    step = 8 if alignment == 8 else 4
    pos = 0
    while pos + 12 <= len(data):
        namesz, descsz, n_type = struct.unpack_from("<III", data, pos)
        pos += 12
        name_end = align_up(pos + namesz, step)
        desc_end = align_up(name_end + descsz, step)
        if desc_end > len(data):
            raise ValueError("truncated ELF note record")
        owner = (
            data[pos : pos + namesz]
            .rstrip(b"\x00")
            .decode("utf-8", errors="replace")
        )
        desc = data[name_end : name_end + descsz]
        notes.append((owner, n_type, desc))
        pos = desc_end
    if pos != len(data):
        raise ValueError("trailing bytes in ELF note section")
    return notes


def parse_defines(header_path: pathlib.Path) -> dict[str, str]:
    """Extract simple #define NAME VALUE entries from a generated C header."""
    defines: dict[str, str] = {}
    pattern = re.compile(r"^\s*#define\s+([A-Za-z_][A-Za-z0-9_]*)\s+(.+?)\s*$")
    for line in header_path.read_text(
        encoding="utf-8", errors="replace"
    ).splitlines():
        match = pattern.match(line)
        if not match:
            continue
        value = re.sub(r"/\*.*?\*/", "", match.group(2)).strip()
        defines[match.group(1)] = value
    return defines


def parse_modinfo(data: bytes) -> dict[str, list[str]]:
    """Parse NUL-separated key=value entries from .modinfo."""
    info: dict[str, list[str]] = {}
    for entry in data.split(b"\x00"):
        if not entry:
            continue
        text = entry.decode("utf-8", errors="replace")
        if "=" not in text:
            continue
        key, value = text.split("=", 1)
        info.setdefault(key, []).append(value)
    return info


def check_headers(args: argparse.Namespace, errors: list[str]) -> None:
    """Validate required autoconf.h flags and asm-offsets.h TSK_STACK_CANARY."""
    autoconf = parse_defines(args.autoconf)
    for cfg in args.require_config:
        if autoconf.get(cfg) != "1":
            errors.append(
                f"{args.autoconf}: missing required '#define {cfg} 1' (check"
                " headers were not regenerated with dropped Kconfig options"
                " such as missing dwarves/pahole)"
            )

    if args.expect_canary_offset is None:
        return
    offsets = parse_defines(args.asm_offsets)
    raw_canary = offsets.get("TSK_STACK_CANARY")
    if raw_canary is None:
        errors.append(f"{args.asm_offsets}: missing TSK_STACK_CANARY")
        return
    actual = int(raw_canary, 0)
    if actual != args.expect_canary_offset:
        errors.append(
            f"{args.asm_offsets}: TSK_STACK_CANARY is {actual}, "
            f"expected {args.expect_canary_offset}"
        )


def check_sections(
    args: argparse.Namespace,
    by_name: dict[str, ElfSection],
    errors: list[str],
) -> None:
    """Validate required, forbidden, and alignment constraints on sections."""
    for name in dict.fromkeys((*BASE_REQUIRED_SECTIONS, *args.require_section)):
        sec = by_name.get(name)
        if sec is None:
            errors.append(f"missing required section {name}")
        elif sec.size == 0:
            errors.append(f"required section {name} is empty")

    forbidden = set(BASE_FORBIDDEN_SECTIONS) | set(args.forbid_section)
    for name in sorted(by_name):
        if name in forbidden or name.startswith(".debug_"):
            errors.append(f"forbidden section present: {name}")

    text_sec = by_name.get(".text")
    if (
        args.require_text_align is not None
        and text_sec is not None
        and text_sec.addralign < args.require_text_align
    ):
        errors.append(
            f".text alignment is {text_sec.addralign}, "
            f"expected at least {args.require_text_align}"
        )


def check_this_module(
    args: argparse.Namespace,
    raw: bytes,
    by_name: dict[str, ElfSection],
    symbols: list[ElfSymbol],
    errors: list[str],
) -> None:
    """Validate struct module size, embedded name, and init relocation."""
    mod_sec = by_name.get(".gnu.linkonce.this_module")
    rela_sec = by_name.get(".rela.gnu.linkonce.this_module")
    if mod_sec is None or rela_sec is None:
        return

    if mod_sec.size != args.expect_this_module_size:
        errors.append(
            f".gnu.linkonce.this_module size is 0x{mod_sec.size:x}, expected"
            f" 0x{args.expect_this_module_size:x} (struct module ABI mismatch)"
        )

    mod_data = section_bytes(raw, mod_sec)
    name_end = MODULE_NAME_OFFSET + MODULE_NAME_LEN
    if name_end > len(mod_data):
        errors.append(".gnu.linkonce.this_module is too small for module name")
    else:
        raw_name = mod_data[MODULE_NAME_OFFSET:name_end].split(b"\x00", 1)[0]
        actual_name = raw_name.decode("utf-8", errors="replace")
        if actual_name != args.name:
            errors.append(
                f"__this_module.name at 0x{MODULE_NAME_OFFSET:x} is "
                f"{actual_name!r}, expected {args.name!r}"
            )

    if rela_sec.size % ELF64_RELA.size != 0:
        errors.append(".rela.gnu.linkonce.this_module has invalid size")
        return
    init_relas: list[tuple[int, int, int]] = []
    for r_offset, r_info, r_addend in ELF64_RELA.iter_unpack(
        section_bytes(raw, rela_sec)
    ):
        sym_idx = r_info >> 32
        if sym_idx >= len(symbols):
            errors.append(
                f".rela.gnu.linkonce.this_module symbol index {sym_idx} out of"
                " range"
            )
        elif symbols[sym_idx].name == "init_module":
            init_relas.append((r_offset, r_info & 0xFFFFFFFF, r_addend))

    if init_relas != [(args.expect_init_offset, R_AARCH64_ABS64, 0)]:
        errors.append(
            f"__this_module relocation for init_module is {init_relas}, "
            f"expected [(0x{args.expect_init_offset:x}, R_AARCH64_ABS64, 0)]"
        )


def check_symbols(
    args: argparse.Namespace,
    raw: bytes,
    sections: list[ElfSection],
    symbols: list[ElfSymbol],
    errors: list[str],
) -> set[str]:
    """Validate defined symbols, values, and prefix words; return undefined."""
    defined: dict[str, ElfSymbol] = {}
    undef_names: set[str] = set()
    for sym in symbols[1:]:
        if not sym.name:
            continue
        if sym.shndx == SHN_UNDEF:
            undef_names.add(sym.name)
        else:
            defined[sym.name] = sym

    for name in dict.fromkeys(
        ("__this_module", "init_module", *args.require_symbol)
    ):
        if name not in defined:
            errors.append(f"missing required defined symbol: {name}")

    for sym_name, expected_val in args.expect_symbol_value:
        sym = defined.get(sym_name)
        if sym is None:
            errors.append(f"missing symbol for value check: {sym_name}")
        elif sym.value != expected_val:
            errors.append(
                f"symbol {sym_name} value is 0x{sym.value:x}, "
                f"expected 0x{expected_val:x}"
            )

    for sym_name, expected_word in args.expect_symbol_prefix_u32:
        sym = defined.get(sym_name)
        if sym is None or sym.shndx >= len(sections):
            errors.append(
                f"missing section-backed symbol for prefix check: {sym_name}"
            )
            continue
        sec_data = section_bytes(raw, sections[sym.shndx])
        if sym.value < 4 or sym.value > len(sec_data):
            errors.append(
                f"symbol {sym_name} at offset 0x{sym.value:x} has no 4-byte"
                " prefix word"
            )
            continue
        (actual_word,) = struct.unpack_from("<I", sec_data, sym.value - 4)
        if actual_word != expected_word:
            errors.append(
                f"symbol {sym_name} prefix word is 0x{actual_word:08x}, "
                f"expected 0x{expected_word:08x}"
            )

    return undef_names


def check_versions_and_modinfo(
    args: argparse.Namespace,
    raw: bytes,
    by_name: dict[str, ElfSection],
    undef_names: set[str],
    symvers: dict[str, tuple[str, str]],
    errors: list[str],
) -> int:
    """Validate __versions CRCs against Module.symvers and check .modinfo."""
    ver_sec = by_name.get("__versions")
    versions: dict[str, int] = {}
    if ver_sec is not None and ver_sec.size % MODVERSION_INFO.size != 0:
        errors.append(
            f"__versions size {ver_sec.size} is not a multiple of"
            f" {MODVERSION_INFO.size}"
        )
    elif ver_sec is not None:
        for crc, raw_name in MODVERSION_INFO.iter_unpack(
            section_bytes(raw, ver_sec)
        ):
            sym_name = raw_name.split(b"\x00", 1)[0].decode(
                "utf-8", errors="replace"
            )
            if sym_name in versions:
                errors.append(f"duplicate __versions entry: {sym_name}")
            if crc == 0:
                errors.append(f"zero CRC in __versions for {sym_name}")
            versions[sym_name] = crc

    needed = {"module_layout", *undef_names}
    for sym_name in sorted(needed | versions.keys()):
        if sym_name not in symvers:
            errors.append(f"symbol missing from Module.symvers: {sym_name}")
            continue
        if sym_name not in needed:
            errors.append(f"unexpected extra __versions entry: {sym_name}")
            continue
        actual_crc = versions.get(sym_name)
        expected_crc = int(symvers[sym_name][0], 16)
        if actual_crc is None:
            errors.append(f"symbol missing from __versions: {sym_name}")
        elif actual_crc != expected_crc:
            errors.append(
                f"__versions CRC mismatch for {sym_name}: "
                f"got 0x{actual_crc:08x}, expected 0x{expected_crc:08x}"
            )

    modinfo_sec = by_name.get(".modinfo")
    if modinfo_sec is None:
        return len(versions)
    info = parse_modinfo(section_bytes(raw, modinfo_sec))
    if info.get("license") != ["GPL"]:
        errors.append(
            f".modinfo license is {info.get('license')}, expected ['GPL']"
        )

    vermagics = info.get("vermagic", [])
    if len(vermagics) != 1:
        errors.append(f".modinfo expected 1 vermagic entry, got {vermagics}")
    else:
        vermagic = vermagics[0]
        if args.expect_vermagic_prefix and not vermagic.startswith(
            args.expect_vermagic_prefix
        ):
            errors.append(
                f"vermagic {vermagic!r} does not start with "
                f"{args.expect_vermagic_prefix!r}"
            )
        if args.expect_vermagic_suffix and not vermagic.endswith(
            args.expect_vermagic_suffix
        ):
            errors.append(
                f"vermagic {vermagic!r} does not end with "
                f"{args.expect_vermagic_suffix!r}"
            )
    return len(versions)


def check_notes(
    args: argparse.Namespace,
    raw: bytes,
    by_name: dict[str, ElfSection],
    errors: list[str],
) -> None:
    """Validate .note.Linux LTO info and .note.gnu.property AArch64 features."""
    linux_sec = by_name.get(".note.Linux")
    if linux_sec is not None and args.expect_lto_note is not None:
        notes = parse_elf_notes(
            section_bytes(raw, linux_sec), linux_sec.addralign
        )
        lto_vals = [
            struct.unpack("<I", desc)[0]
            for owner, n_type, desc in notes
            if owner == "Linux"
            and n_type == LINUX_ELFNOTE_LTO_INFO
            and len(desc) == 4
        ]
        if lto_vals != [args.expect_lto_note]:
            errors.append(
                f".note.Linux LINUX_ELFNOTE_LTO_INFO is {lto_vals}, "
                f"expected [{args.expect_lto_note}]"
            )

    prop_sec = by_name.get(".note.gnu.property")
    if prop_sec is None or not args.require_aarch64_feature:
        return
    notes = parse_elf_notes(section_bytes(raw, prop_sec), prop_sec.addralign)
    features = 0
    for owner, n_type, desc in notes:
        if owner != "GNU" or n_type != NT_GNU_PROPERTY_TYPE_0:
            continue
        pos = 0
        while pos + 8 <= len(desc):
            pr_type, pr_datasz = struct.unpack_from("<II", desc, pos)
            pos += 8
            data_end = pos + pr_datasz
            if data_end > len(desc):
                errors.append(
                    "truncated GNU property entry in .note.gnu.property"
                )
                return
            if pr_type == GNU_PROPERTY_AARCH64_FEATURE_1_AND and pr_datasz == 4:
                (features,) = struct.unpack_from("<I", desc, pos)
            pos = align_up(data_end, 8)

    for feat in args.require_aarch64_feature:
        bit = AARCH64_FEATURE_BITS[feat]
        if (features & bit) == 0:
            errors.append(
                f".note.gnu.property missing AArch64 feature {feat.upper()} "
                f"(mask: 0x{features:x})"
            )


def validate_ko(args: argparse.Namespace) -> int:
    """Validate a built kernel module against its platform ABI profile."""
    errors: list[str] = []
    try:
        check_headers(args, errors)
        raw = args.ko.read_bytes()
        sections, by_name = parse_elf64_rel(raw)
        check_sections(args, by_name, errors)
        symtab = by_name.get(".symtab")
        undef_names: set[str] = set()
        if symtab is not None:
            symbols = parse_symbols(raw, sections, symtab)
            undef_names = check_symbols(args, raw, sections, symbols, errors)
            check_this_module(args, raw, by_name, symbols, errors)
        symvers = load_symvers(args.symvers)
        version_count = check_versions_and_modinfo(
            args, raw, by_name, undef_names, symvers, errors
        )
        check_notes(args, raw, by_name, errors)
    except (OSError, ValueError, struct.error) as exc:
        errors.append(str(exc))
        version_count = 0

    display_path = str(args.ko).removesuffix(".tmp")
    if errors:
        print(
            f"[-] Kernel module validation failed for {display_path}:",
            file=sys.stderr,
        )
        for err in errors:
            print(f"    {err}", file=sys.stderr)
        return 1

    print(
        f"[+] Validated {display_path} "
        f"(this_module: 0x{args.expect_this_module_size:x}, "
        f"versions: {version_count})"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Emit .mod.c or validate a built .ko."
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    gen = sub.add_parser("gen-mod", help="Generate <module>.mod.c.")
    gen.add_argument("--obj", required=True, type=pathlib.Path)
    gen.add_argument("--symvers", required=True, type=pathlib.Path)
    gen.add_argument("--nm", default="llvm-nm")
    gen.add_argument("--out", required=True, type=pathlib.Path)

    val = sub.add_parser("validate", help="Validate a built <module>.ko ABI.")
    val.add_argument("--ko", required=True, type=pathlib.Path)
    val.add_argument("--name", required=True)
    val.add_argument("--autoconf", required=True, type=pathlib.Path)
    val.add_argument("--asm-offsets", required=True, type=pathlib.Path)
    val.add_argument("--symvers", required=True, type=pathlib.Path)
    val.add_argument("--require-config", action="append", default=[])
    val.add_argument("--expect-canary-offset", type=parse_int)
    val.add_argument("--expect-this-module-size", required=True, type=parse_int)
    val.add_argument("--expect-init-offset", required=True, type=parse_int)
    val.add_argument("--expect-vermagic-prefix", default="")
    val.add_argument("--expect-vermagic-suffix", default="")
    val.add_argument("--expect-lto-note", type=int, choices=(0, 1))
    val.add_argument(
        "--require-aarch64-feature",
        action="append",
        choices=sorted(AARCH64_FEATURE_BITS),
        default=[],
    )
    val.add_argument("--require-section", action="append", default=[])
    val.add_argument("--forbid-section", action="append", default=[])
    val.add_argument("--require-text-align", type=parse_int)
    val.add_argument("--require-symbol", action="append", default=[])
    val.add_argument(
        "--expect-symbol-value",
        action="append",
        type=parse_name_int,
        default=[],
    )
    val.add_argument(
        "--expect-symbol-prefix-u32",
        action="append",
        type=parse_name_int,
        default=[],
    )

    args = parser.parse_args()
    if args.cmd == "gen-mod":
        return generate_mod_c(args.obj, args.symvers, args.nm, args.out)
    return validate_ko(args)


if __name__ == "__main__":
    raise SystemExit(main())
