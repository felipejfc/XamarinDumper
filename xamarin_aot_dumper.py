#!/usr/bin/env python3
"""
Xamarin AOT Dumper — Static Binary Annotator

Parses Xamarin/MAUI AOT-compiled binaries (iOS or Android) and produces a mapping
of every managed .NET method to its native address, plus full type information
(classes, structs, enums, interfaces, fields, properties, events, generics).

Output can be used to annotate IDA/Ghidra/Binary Ninja with class names, method names, and signatures.

Supports:
  - iOS: Mach-O binary + .dll files + .aotdata.arm64 files from .app bundles
  - Android: libaot-*.dll.so ELF files + .dll files from extracted APKs

Supports multiple Mono AOT format versions by auto-detecting the struct layout.

Usage (iOS):
    python3 xamarin_aot_dumper.py \
        --app "/path/to/MyApp.app" \
        --out output/dump.json

Usage (Android):
    python3 xamarin_aot_dumper.py \
        --android "/path/to/extracted/lib/arm64-v8a/" \
        --out output/dump.json

    # With dump.cs and Ghidra script
    python3 xamarin_aot_dumper.py \
        --android "/path/to/extracted/lib/arm64-v8a/" \
        --out output/dump.json \
        --dump-cs output/dump.cs \
        --ghidra output/ghidra_annotate.py
"""

import argparse
import json
import os
import struct
import sys
import tempfile
from pathlib import Path

try:
    import dnfile
except ImportError:
    sys.exit("Error: dnfile not installed. Run: pip3 install dnfile")


# ---------------------------------------------------------------------------
# MonoAotFileInfo struct layouts.
#
# The struct evolves across Mono/Xamarin/.NET releases — new pointer or scalar
# fields get inserted, shifting all subsequent offsets.  We store the byte
# offset of every field we care about.
#
# Keys are representative version numbers (not exhaustive — many versions
# share the same struct shape).  Discovery tries every layout against any
# detected version.
#
# Layouts verified against:
#   mono/mono tags:    mono-6.0.0.313 (v156), mono-6.4.0.198 (v162),
#                      mono-6.8.0.105 (v171), mono-6.12.0.182 (v172),
#                      main (v180)
#   dotnet/runtime:    v6.0.0 (v182), v7.0.0 (v183), v8.0.0 (v185),
#                      v9.0.0 (v186), main (v187)
# ---------------------------------------------------------------------------

AOT_LAYOUTS = {
    # ── Layout D ──────────────────────────────────────────────────────────
    # .NET 6–10+ (v180–v187+)
    # Has method_flags_table pointer; has plt_got_info_offset_base,
    # llvm_got_size, call_table_entry_size scalars.
    # Pointer section: 39 gpointers → assembly_name at 0x108.
    # v186+ adds n_exported_methods/exported_methods scalars *after*
    # datafile_size, which doesn't affect any offset we read.
    185: {
        "jit_code_start":        0x30,
        "jit_code_end":          0x38,
        "method_addresses":      0x40,
        "assembly_name":         0x108,
        "plt":                   0x110,
        "plt_end":               0x118,
        "nmethods":              0x154,
        "flags":                 0x15C,
        "call_table_entry_size": 0x188,
        "datafile_size":         0x190,
    },

    # ── Layout C (empirical Xamarin.iOS) ──────────────────────────────────
    # Xamarin.iOS builds (~v176 range) — no method_flags_table pointer but
    # *with* plt_got_info_offset_base / llvm_got_size scalars (Xamarin fork
    # cherry-picked these earlier than upstream Mono).
    # Pointer section: 38 gpointers → assembly_name at 0x100.
    176: {
        "jit_code_start":        0x30,
        "jit_code_end":          0x38,
        "method_addresses":      0x40,
        "assembly_name":         0x100,
        "plt":                   0x108,
        "plt_end":               0x110,
        "nmethods":              0x14C,
        "flags":                 0x154,
        "call_table_entry_size": 0x180,
        "datafile_size":         0x188,
    },

    # ── Layout B ──────────────────────────────────────────────────────────
    # Open-source Mono 6.8 / 6.12 (v171, v172)
    # No method_flags_table pointer.  Scalar section lacks
    # plt_got_info_offset_base and llvm_got_size (vs Layout C).
    # Pointer section: 38 gpointers → assembly_name at 0x100.
    171: {
        "jit_code_start":        0x30,
        "jit_code_end":          0x38,
        "method_addresses":      0x40,
        "assembly_name":         0x100,
        "plt":                   0x108,
        "plt_end":               0x110,
        "nmethods":              0x144,
        "flags":                 0x14C,
        "call_table_entry_size": 0x178,
        "datafile_size":         0x180,
    },

    # ── Layout B-alt (empirical Xamarin.iOS) ──────────────────────────────
    # Similar to Layout C but one fewer pointer (e.g. no
    # llvm_got_info_offsets).  Found in some Xamarin.iOS 14.x binaries.
    # Pointer section: 37 gpointers → assembly_name at 0xF8.
    170: {
        "jit_code_start":        0x30,
        "jit_code_end":          0x38,
        "method_addresses":      0x40,
        "assembly_name":         0xF8,
        "plt":                   0x100,
        "plt_end":               0x108,
        "nmethods":              0x144,
        "flags":                 0x14C,
        "call_table_entry_size": 0x178,
        "datafile_size":         0x180,
    },

    # ── Layout A ──────────────────────────────────────────────────────────
    # Open-source Mono 6.0 / 6.4 (v156, v162)
    # No method_flags_table.  Scalar section has *no*
    # plt_got_info_offset_base, llvm_got_size, or call_table_entry_size.
    # Pointer section: 38 gpointers → assembly_name at 0x100.
    # call_table_entry_size=None → defaults to 4 (ARM64 BL instruction).
    156: {
        "jit_code_start":        0x30,
        "jit_code_end":          0x38,
        "method_addresses":      0x40,
        "assembly_name":         0x100,
        "plt":                   0x108,
        "plt_end":               0x110,
        "nmethods":              0x144,
        "flags":                 0x14C,
        "call_table_entry_size": None,
        "datafile_size":         0x17C,
    },
}

# Range of AOT versions we'll consider when auto-detecting
AOT_VERSION_MIN = 150
AOT_VERSION_MAX = 250

# Sentinel value — a method_addresses entry pointing back to table start = not compiled
FLAG_SEPARATE_DATA = 0x40


# ---------------------------------------------------------------------------
# .NET metadata constants
# ---------------------------------------------------------------------------

# TypeDef attributes (ECMA-335 II.23.1.15)
TD_VISIBILITY_MASK     = 0x00000007
TD_NOT_PUBLIC           = 0x00000000
TD_PUBLIC               = 0x00000001
TD_NESTED_PUBLIC        = 0x00000002
TD_NESTED_PRIVATE       = 0x00000003
TD_NESTED_FAMILY        = 0x00000004
TD_NESTED_ASSEMBLY      = 0x00000005
TD_NESTED_FAM_AND_ASSEM = 0x00000006
TD_NESTED_FAM_OR_ASSEM  = 0x00000007
TD_INTERFACE            = 0x00000020
TD_ABSTRACT             = 0x00000080
TD_SEALED               = 0x00000100
TD_SERIALIZABLE         = 0x00002000

# Field attributes (ECMA-335 II.23.1.5)
FD_ACCESS_MASK    = 0x0007
FD_PRIVATE        = 0x0001
FD_FAM_AND_ASSEM  = 0x0002
FD_ASSEMBLY       = 0x0003
FD_FAMILY         = 0x0004
FD_FAM_OR_ASSEM   = 0x0005
FD_PUBLIC         = 0x0006
FD_STATIC         = 0x0010
FD_INIT_ONLY      = 0x0020
FD_LITERAL        = 0x0040

# Method attributes (ECMA-335 II.23.1.10)
MD_ACCESS_MASK   = 0x0007
MD_PRIVATE       = 0x0001
MD_FAM_AND_ASSEM = 0x0002
MD_ASSEMBLY      = 0x0003
MD_FAMILY        = 0x0004
MD_FAM_OR_ASSEM  = 0x0005
MD_PUBLIC        = 0x0006
MD_STATIC        = 0x0010
MD_FINAL         = 0x0020
MD_VIRTUAL       = 0x0040
MD_ABSTRACT      = 0x0400
MD_SPECIAL_NAME  = 0x0800

# MethodSemantics flags
MS_SETTER  = 0x0001
MS_GETTER  = 0x0002
MS_OTHER   = 0x0004
MS_ADDON   = 0x0008
MS_REMOVEON = 0x0010
MS_FIRE    = 0x0020

# Element types for CLI metadata signatures (ECMA-335 II.23.1.16)
ETYPE_END          = 0x00
ETYPE_VOID         = 0x01
ETYPE_BOOLEAN      = 0x02
ETYPE_CHAR         = 0x03
ETYPE_I1           = 0x04
ETYPE_U1           = 0x05
ETYPE_I2           = 0x06
ETYPE_U2           = 0x07
ETYPE_I4           = 0x08
ETYPE_U4           = 0x09
ETYPE_I8           = 0x0A
ETYPE_U8           = 0x0B
ETYPE_R4           = 0x0C
ETYPE_R8           = 0x0D
ETYPE_STRING       = 0x0E
ETYPE_PTR          = 0x0F
ETYPE_BYREF        = 0x10
ETYPE_VALUETYPE    = 0x11
ETYPE_CLASS        = 0x12
ETYPE_VAR          = 0x13
ETYPE_ARRAY        = 0x14
ETYPE_GENERICINST  = 0x15
ETYPE_TYPEDBYREF   = 0x16
ETYPE_I            = 0x18
ETYPE_U            = 0x19
ETYPE_FNPTR        = 0x1B
ETYPE_OBJECT       = 0x1C
ETYPE_SZARRAY      = 0x1D
ETYPE_MVAR         = 0x1E
ETYPE_CMOD_REQD    = 0x1F
ETYPE_CMOD_OPT     = 0x20
ETYPE_PINNED       = 0x45
ETYPE_SENTINEL     = 0x41

PRIMITIVE_NAMES = {
    ETYPE_VOID: "void", ETYPE_BOOLEAN: "bool", ETYPE_CHAR: "char",
    ETYPE_I1: "sbyte", ETYPE_U1: "byte", ETYPE_I2: "short", ETYPE_U2: "ushort",
    ETYPE_I4: "int", ETYPE_U4: "uint", ETYPE_I8: "long", ETYPE_U8: "ulong",
    ETYPE_R4: "float", ETYPE_R8: "double", ETYPE_STRING: "string",
    ETYPE_TYPEDBYREF: "TypedReference", ETYPE_I: "IntPtr", ETYPE_U: "UIntPtr",
    ETYPE_OBJECT: "object",
}


# ---------------------------------------------------------------------------
# .NET signature blob parser (ECMA-335 II.23.2)
# ---------------------------------------------------------------------------

class SigParser:
    """Minimal .NET metadata signature blob parser."""

    def __init__(self, data, resolve_type_fn):
        self.data = data if data else b""
        self.pos = 0
        self.resolve_type = resolve_type_fn

    def _read_byte(self):
        if self.pos >= len(self.data):
            raise IndexError("sig overflow")
        b = self.data[self.pos]
        self.pos += 1
        return b

    def _read_compressed_uint(self):
        b0 = self._read_byte()
        if b0 & 0x80 == 0:
            return b0
        elif b0 & 0xC0 == 0x80:
            b1 = self._read_byte()
            return ((b0 & 0x3F) << 8) | b1
        elif b0 & 0xE0 == 0xC0:
            b1 = self._read_byte()
            b2 = self._read_byte()
            b3 = self._read_byte()
            return ((b0 & 0x1F) << 24) | (b1 << 16) | (b2 << 8) | b3
        return b0

    def _read_type_def_or_ref(self):
        coded = self._read_compressed_uint()
        return self.resolve_type(coded)

    def parse_type(self):
        try:
            return self._parse_type_inner()
        except (IndexError, KeyError):
            return "???"

    def _parse_type_inner(self):
        etype = self._read_byte()

        if etype in PRIMITIVE_NAMES:
            return PRIMITIVE_NAMES[etype]

        if etype in (ETYPE_VALUETYPE, ETYPE_CLASS):
            return self._read_type_def_or_ref()

        if etype == ETYPE_SZARRAY:
            inner = self._parse_type_inner()
            return f"{inner}[]"

        if etype == ETYPE_PTR:
            if self.pos < len(self.data) and self.data[self.pos] == ETYPE_VOID:
                self.pos += 1
                return "void*"
            inner = self._parse_type_inner()
            return f"{inner}*"

        if etype == ETYPE_BYREF:
            inner = self._parse_type_inner()
            return f"ref {inner}"

        if etype == ETYPE_GENERICINST:
            self._read_byte()  # CLASS or VALUETYPE tag
            type_name = self._read_type_def_or_ref()
            arg_count = self._read_compressed_uint()
            args = [self._parse_type_inner() for _ in range(arg_count)]
            base = type_name.split('`')[0] if '`' in type_name else type_name
            return f"{base}<{', '.join(args)}>"

        if etype == ETYPE_VAR:
            index = self._read_compressed_uint()
            return f"T{index}" if index > 0 else "T"

        if etype == ETYPE_MVAR:
            index = self._read_compressed_uint()
            return f"TM{index}" if index > 0 else "TM"

        if etype == ETYPE_ARRAY:
            elem = self._parse_type_inner()
            rank = self._read_compressed_uint()
            num_sizes = self._read_compressed_uint()
            for _ in range(num_sizes):
                self._read_compressed_uint()
            num_lobounds = self._read_compressed_uint()
            for _ in range(num_lobounds):
                self._read_compressed_uint()
            if rank <= 1:
                return f"{elem}[]"
            return f"{elem}[{','*(rank-1)}]"

        if etype == ETYPE_FNPTR:
            return "IntPtr"

        if etype == ETYPE_PINNED:
            return self._parse_type_inner()

        if etype in (ETYPE_CMOD_REQD, ETYPE_CMOD_OPT):
            self._read_type_def_or_ref()
            return self._parse_type_inner()

        if etype == ETYPE_SENTINEL:
            return self._parse_type_inner()

        return f"/* 0x{etype:02x} */"

    def parse_field_sig(self):
        """Parse FieldSig: FIELD Type. Returns type string."""
        try:
            self._read_byte()  # calling convention (0x06 = FIELD)
            return self.parse_type()
        except (IndexError, KeyError):
            return "???"

    def parse_method_sig(self):
        """Parse MethodDefSig. Returns (return_type, [param_types], generic_param_count)."""
        try:
            cc = self._read_byte()
            gen_count = 0
            if cc & 0x10:  # GENERIC
                gen_count = self._read_compressed_uint()
            param_count = self._read_compressed_uint()
            ret_type = self.parse_type()
            param_types = [self.parse_type() for _ in range(param_count)]
            return ret_type, param_types, gen_count
        except (IndexError, KeyError):
            return "???", [], 0

    def parse_property_sig(self):
        """Parse PropertySig. Returns property type string."""
        try:
            self._read_byte()  # PROPERTY calling convention
            self._read_compressed_uint()  # param count
            return self.parse_type()
        except (IndexError, KeyError):
            return "???"


# ---------------------------------------------------------------------------
# .NET metadata extraction helpers
# ---------------------------------------------------------------------------

def _get_sig_bytes(row, col_name):
    """Get raw signature bytes from a row's blob column (HeapItemBinary)."""
    sig = getattr(row, col_name, None)
    if sig is None:
        return None
    if isinstance(sig, (bytes, bytearray)):
        return bytes(sig)
    # dnfile HeapItemBinary
    if hasattr(sig, 'value'):
        v = sig.value
        if isinstance(v, (bytes, bytearray)):
            return bytes(v)
    return None


def _build_type_name_map(md):
    """Build map from TypeDefOrRef coded index to full type name."""
    name_map = {}

    if md.TypeDef:
        for i, td in enumerate(md.TypeDef):
            row = i + 1
            coded = (row << 2) | 0  # tag 0 = TypeDef
            ns = str(td.TypeNamespace) if td.TypeNamespace else ""
            name = str(td.TypeName)
            name_map[coded] = f"{ns}.{name}" if ns else name

    if md.TypeRef:
        for i, tr in enumerate(md.TypeRef):
            row = i + 1
            coded = (row << 2) | 1  # tag 1 = TypeRef
            ns = str(tr.TypeNamespace) if tr.TypeNamespace else ""
            name = str(tr.TypeName)
            name_map[coded] = f"{ns}.{name}" if ns else name

    return name_map


def _resolve_type_row_name(obj):
    """Get full name from a resolved TypeDef/TypeRef row or coded index object."""
    if obj is None:
        return None
    # dnfile coded index (TypeDefOrRef, HasConstant, etc.) — dereference to row
    row = obj.row if hasattr(obj, 'row') else obj
    if row is None:
        return None
    try:
        ns = str(row.TypeNamespace) if row.TypeNamespace else ""
        name = str(row.TypeName)
        return f"{ns}.{name}" if ns else name
    except AttributeError:
        return None


def _get_row_index(obj):
    """Get the 1-based row index from an MDTableIndex or coded index object."""
    if obj is None:
        return None
    if isinstance(obj, int):
        return obj
    if hasattr(obj, 'row_index'):
        return obj.row_index
    return None


def _visibility_str_type(flags, is_nested):
    vis = flags & TD_VISIBILITY_MASK
    if is_nested:
        return {
            TD_NESTED_PUBLIC: "public", TD_NESTED_PRIVATE: "private",
            TD_NESTED_FAMILY: "protected", TD_NESTED_ASSEMBLY: "internal",
            TD_NESTED_FAM_AND_ASSEM: "private protected",
            TD_NESTED_FAM_OR_ASSEM: "protected internal",
        }.get(vis, "")
    return "public" if vis == TD_PUBLIC else ""


def _visibility_str_field(flags):
    return {
        FD_PUBLIC: "public", FD_PRIVATE: "private", FD_FAMILY: "protected",
        FD_ASSEMBLY: "internal", FD_FAM_OR_ASSEM: "protected internal",
        FD_FAM_AND_ASSEM: "private protected",
    }.get(flags & FD_ACCESS_MASK, "")


def _visibility_str_method(flags):
    return {
        MD_PUBLIC: "public", MD_PRIVATE: "private", MD_FAMILY: "protected",
        MD_ASSEMBLY: "internal", MD_FAM_OR_ASSEM: "protected internal",
        MD_FAM_AND_ASSEM: "private protected",
    }.get(flags & MD_ACCESS_MASK, "")


def _type_kind(flags, base_type_name):
    if flags & TD_INTERFACE:
        return "interface"
    if base_type_name == "System.Enum":
        return "enum"
    if base_type_name == "System.ValueType" or base_type_name == "System.ValueType":
        return "struct"
    return "class"


def _type_modifiers_str(flags, kind):
    parts = []
    if kind == "class":
        if (flags & TD_ABSTRACT) and (flags & TD_SEALED):
            parts.append("static")
        elif flags & TD_ABSTRACT:
            parts.append("abstract")
        elif flags & TD_SEALED:
            parts.append("sealed")
    return " ".join(parts)


def _decode_constant_value(const_type, value_blob):
    """Decode a Constant table value blob based on element type."""
    if value_blob is None or len(value_blob) == 0:
        return None
    try:
        if const_type in (ETYPE_BOOLEAN,):
            return bool(value_blob[0])
        elif const_type in (ETYPE_I1,):
            return struct.unpack_from("<b", value_blob)[0]
        elif const_type in (ETYPE_U1,):
            return struct.unpack_from("<B", value_blob)[0]
        elif const_type in (ETYPE_I2, ETYPE_CHAR):
            return struct.unpack_from("<h", value_blob)[0]
        elif const_type in (ETYPE_U2,):
            return struct.unpack_from("<H", value_blob)[0]
        elif const_type in (ETYPE_I4,):
            return struct.unpack_from("<i", value_blob)[0]
        elif const_type in (ETYPE_U4,):
            return struct.unpack_from("<I", value_blob)[0]
        elif const_type in (ETYPE_I8,):
            return struct.unpack_from("<q", value_blob)[0]
        elif const_type in (ETYPE_U8,):
            return struct.unpack_from("<Q", value_blob)[0]
        elif const_type in (ETYPE_R4,):
            return struct.unpack_from("<f", value_blob)[0]
        elif const_type in (ETYPE_R8,):
            return struct.unpack_from("<d", value_blob)[0]
        elif const_type in (ETYPE_STRING,):
            return value_blob.decode('utf-16-le', errors='replace').rstrip('\x00')
    except Exception:
        pass
    return None


# ---------------------------------------------------------------------------
# Mach-O parsing (no lief dependency — pure struct-based)
# ---------------------------------------------------------------------------

def parse_macho(binary_path):
    """Parse a Mach-O binary, return (raw_data, vm_base, segments_dict)."""
    with open(binary_path, "rb") as f:
        data = f.read()

    magic = struct.unpack_from("<I", data, 0)[0]

    # Handle FAT (universal) binary — pick ARM64 slice
    if magic in (0xCAFEBABE, 0xBEBAFECA):
        nfat = struct.unpack_from(">I", data, 4)[0]
        for i in range(nfat):
            fat_off = 8 + i * 20
            cpu_type = struct.unpack_from(">I", data, fat_off)[0]
            slice_offset = struct.unpack_from(">I", data, fat_off + 8)[0]
            slice_size = struct.unpack_from(">I", data, fat_off + 12)[0]
            if cpu_type == 0x0100000C:  # CPU_TYPE_ARM64
                data = data[slice_offset:slice_offset + slice_size]
                break
        else:
            sys.exit("Error: No ARM64 slice found in FAT binary")

    magic = struct.unpack_from("<I", data, 0)[0]
    if magic == 0xFEEDFACF:
        is64 = True
        hdr_size = 32
    elif magic == 0xFEEDFACE:
        is64 = False
        hdr_size = 28
    else:
        sys.exit(f"Error: Unrecognised Mach-O magic 0x{magic:08x}")

    ncmds = struct.unpack_from("<I", data, 16)[0]
    lc_off = hdr_size

    segments = {}
    vm_base = None

    lc_segment = 0x19 if is64 else 0x01
    ptr_fmt = "<Q" if is64 else "<I"
    ptr_size = 8 if is64 else 4

    for _ in range(ncmds):
        cmd = struct.unpack_from("<I", data, lc_off)[0]
        cmdsize = struct.unpack_from("<I", data, lc_off + 4)[0]

        if cmd == lc_segment:
            segname = data[lc_off + 8:lc_off + 24].split(b'\x00')[0].decode()
            p = lc_off + 24
            vmaddr = struct.unpack_from(ptr_fmt, data, p)[0]; p += ptr_size
            vmsize = struct.unpack_from(ptr_fmt, data, p)[0]; p += ptr_size
            fileoff = struct.unpack_from(ptr_fmt, data, p)[0]; p += ptr_size
            filesize = struct.unpack_from(ptr_fmt, data, p)[0]; p += ptr_size

            segments[segname] = {
                "vmaddr": vmaddr, "vmsize": vmsize,
                "fileoff": fileoff, "filesize": filesize,
            }
            if segname == "__TEXT":
                vm_base = vmaddr - fileoff

        lc_off += cmdsize

    if vm_base is None:
        sys.exit("Error: __TEXT segment not found — cannot determine VM base")

    return data, vm_base, segments


# ---------------------------------------------------------------------------
# LZ4 block decompression (pure Python — no external dependency)
# ---------------------------------------------------------------------------

def _lz4_decompress(src, uncompressed_size):
    """Decompress an LZ4 block. Returns bytes of length uncompressed_size."""
    dst = bytearray(uncompressed_size)
    sp = 0
    dp = 0
    sl = len(src)

    while sp < sl and dp < uncompressed_size:
        token = src[sp]; sp += 1

        # Literal run
        lit = (token >> 4) & 0xF
        if lit == 15:
            while sp < sl:
                extra = src[sp]; sp += 1
                lit += extra
                if extra < 255:
                    break
        if lit > 0:
            end = min(sp + lit, sl)
            n = min(end - sp, uncompressed_size - dp)
            dst[dp:dp + n] = src[sp:sp + n]
            sp += lit; dp += n

        if dp >= uncompressed_size or sp + 2 > sl:
            break

        # Match copy
        match_off = src[sp] | (src[sp + 1] << 8); sp += 2
        if match_off == 0:
            break
        match_len = (token & 0xF) + 4
        if (token & 0xF) == 15:
            while sp < sl:
                extra = src[sp]; sp += 1
                match_len += extra
                if extra < 255:
                    break
        mp = dp - match_off
        for i in range(match_len):
            if dp >= uncompressed_size:
                break
            dst[dp] = dst[mp + (i % match_off)]
            dp += 1

    return bytes(dst[:dp])


# ---------------------------------------------------------------------------
# XABA blob parsing (Android assemblies packaging)
#
# .NET MAUI packages DLLs inside `libassemblies.*.blob.so` ELF files.
# The ELF contains a `payload` section with the XABA format:
#   - Header: XABA magic(4) + version_flags(4) + entry_count(4) + header_size(4)
#   - Hash index tables (2 tables, each entry_count * 12 bytes)
#   - Name table: length-prefixed assembly names (u32 len + name bytes)
#   - XALZ compressed DLLs: XALZ magic(4) + desc_idx(4) + uncomp_size(4) + lz4_data
# ---------------------------------------------------------------------------

def extract_dlls_from_xaba(blob_path):
    """Extract DLLs from a XABA blob ELF file.

    Returns {assembly_stem: bytes} mapping assembly name (without .dll) to DLL bytes.
    """
    with open(blob_path, "rb") as f:
        data = f.read()

    if data[:4] != b'\x7fELF':
        return {}

    # Find the 'payload' section in the ELF
    e_shoff = struct.unpack_from('<Q', data, 40)[0]
    e_shnum = struct.unpack_from('<H', data, 60)[0]
    e_shstrndx = struct.unpack_from('<H', data, 62)[0]

    shstr_sh_offset = 0
    if e_shstrndx < e_shnum:
        shstr_hdr_off = e_shoff + e_shstrndx * 64
        shstr_sh_offset = struct.unpack_from('<Q', data, shstr_hdr_off + 24)[0]

    payload_offset = payload_size = 0
    for i in range(e_shnum):
        off = e_shoff + i * 64
        sh_name_idx = struct.unpack_from('<I', data, off)[0]
        sh_offset = struct.unpack_from('<Q', data, off + 24)[0]
        sh_size = struct.unpack_from('<Q', data, off + 32)[0]
        name_end = data.find(b'\x00', shstr_sh_offset + sh_name_idx)
        name = data[shstr_sh_offset + sh_name_idx:name_end].decode('ascii', errors='replace')
        if name == 'payload':
            payload_offset, payload_size = sh_offset, sh_size

    if payload_offset == 0:
        return {}

    # Verify XABA magic
    if data[payload_offset:payload_offset + 4] != b'XABA':
        return {}

    entry_count = struct.unpack_from('<I', data, payload_offset + 8)[0]
    payload_end = payload_offset + payload_size

    # Find first XALZ block — the name table is immediately before it
    first_xalz = data.find(b'XALZ', payload_offset, payload_end)
    if first_xalz < 0:
        return {}

    # Parse length-prefixed names backwards from the first XALZ position.
    # Names are stored as: u32_length + name_bytes, consecutively.
    # We find the start by trial: try reading entry_count names ending at first_xalz.
    # The name table typically starts after the hash index tables.
    name_table_end = first_xalz
    names = []
    # Scan backwards to find start: first name's length prefix is 4 bytes before its data
    # Try starting from various offsets after the header
    name_start_found = False
    for candidate_start in range(payload_offset + 0x18, name_table_end - 4):
        pos = candidate_start
        trial_names = []
        valid = True
        for _ in range(entry_count):
            if pos + 4 > name_table_end:
                valid = False
                break
            nlen = struct.unpack_from('<I', data, pos)[0]
            pos += 4
            if nlen == 0 or nlen > 256 or pos + nlen > name_table_end:
                valid = False
                break
            name = data[pos:pos + nlen]
            if not name.endswith(b'.dll'):
                valid = False
                break
            trial_names.append(name.decode('ascii', errors='replace'))
            pos += nlen
        if valid and len(trial_names) == entry_count and pos == name_table_end:
            names = trial_names
            name_start_found = True
            break

    if not name_start_found:
        return {}

    # Find all XALZ entries and decompress
    results = {}
    xalz_positions = []
    search_pos = payload_offset
    payload_end = payload_offset + payload_size
    while search_pos < payload_end:
        idx = data.find(b'XALZ', search_pos, payload_end)
        if idx < 0:
            break
        desc_idx = struct.unpack_from('<I', data, idx + 4)[0]
        uncomp_size = struct.unpack_from('<I', data, idx + 8)[0]
        xalz_positions.append((idx, desc_idx, uncomp_size))
        search_pos = idx + 4

    for i, (xalz_off, desc_idx, uncomp_size) in enumerate(xalz_positions):
        # Compressed data follows the 12-byte XALZ header
        comp_start = xalz_off + 12
        if i + 1 < len(xalz_positions):
            comp_end = xalz_positions[i + 1][0]
        else:
            comp_end = payload_end
        comp_data = data[comp_start:comp_end]

        if desc_idx < len(names):
            dll_name = names[desc_idx]
            stem = dll_name[:-4] if dll_name.endswith('.dll') else dll_name
            try:
                dll_bytes = _lz4_decompress(comp_data, uncomp_size)
                if dll_bytes[:2] == b'MZ':
                    results[stem] = dll_bytes
            except Exception:
                pass

    return results


# ---------------------------------------------------------------------------
# ELF parsing (Android AOT — one .so per assembly)
# ---------------------------------------------------------------------------

# ELF constants
R_AARCH64_RELATIVE = 1027  # R_AARCH64_RELATIVE relocation type

def parse_elf(so_path):
    """Parse an ELF64 ARM64 .so file.

    Returns (data, load_segments, dynsym_entries, relocations).
    - load_segments: [{p_offset, p_vaddr, p_filesz, p_memsz}, ...]
    - dynsym_entries: [(name_str, st_value, st_size, st_info), ...]
    - relocations: [(r_offset_vma, r_type, r_addend), ...] from .rela.dyn
    """
    with open(so_path, "rb") as f:
        data = f.read()

    magic = data[:4]
    if magic != b'\x7fELF':
        return None, None, None, None

    ei_class = data[4]
    if ei_class != 2:  # ELFCLASS64
        return None, None, None, None

    e_phoff = struct.unpack_from('<Q', data, 32)[0]
    e_shoff = struct.unpack_from('<Q', data, 40)[0]
    e_phnum = struct.unpack_from('<H', data, 56)[0]
    e_shnum = struct.unpack_from('<H', data, 60)[0]
    e_shstrndx = struct.unpack_from('<H', data, 62)[0]

    # Program headers (LOAD segments)
    load_segments = []
    for i in range(e_phnum):
        off = e_phoff + i * 56
        p_type = struct.unpack_from('<I', data, off)[0]
        if p_type == 1:  # PT_LOAD
            p_offset = struct.unpack_from('<Q', data, off + 8)[0]
            p_vaddr = struct.unpack_from('<Q', data, off + 16)[0]
            p_filesz = struct.unpack_from('<Q', data, off + 32)[0]
            p_memsz = struct.unpack_from('<Q', data, off + 40)[0]
            load_segments.append({
                "p_offset": p_offset,
                "p_vaddr": p_vaddr,
                "p_filesz": p_filesz,
                "p_memsz": p_memsz,
            })

    # Section headers — find .dynsym, .dynstr, .rela.dyn by name
    shstr_sh_offset = 0
    if e_shstrndx < e_shnum:
        shstr_hdr_off = e_shoff + e_shstrndx * 64
        shstr_sh_offset = struct.unpack_from('<Q', data, shstr_hdr_off + 24)[0]

    def _section_name(idx):
        end = data.find(b'\x00', shstr_sh_offset + idx)
        if end < 0:
            return ""
        return data[shstr_sh_offset + idx:end].decode('ascii', errors='replace')

    dynsym_offset = dynsym_size = 0
    dynstr_offset = 0
    rela_dyn_offset = rela_dyn_size = 0

    for i in range(e_shnum):
        off = e_shoff + i * 64
        sh_name_idx = struct.unpack_from('<I', data, off)[0]
        sh_offset = struct.unpack_from('<Q', data, off + 24)[0]
        sh_size = struct.unpack_from('<Q', data, off + 32)[0]
        name = _section_name(sh_name_idx)
        if name == '.dynsym':
            dynsym_offset, dynsym_size = sh_offset, sh_size
        elif name == '.dynstr':
            dynstr_offset = sh_offset
        elif name == '.rela.dyn':
            rela_dyn_offset, rela_dyn_size = sh_offset, sh_size

    # Parse .dynsym
    dynsym_entries = []
    if dynsym_offset and dynsym_size:
        n_syms = dynsym_size // 24
        for i in range(n_syms):
            off = dynsym_offset + i * 24
            st_name = struct.unpack_from('<I', data, off)[0]
            st_info = data[off + 4]
            st_value = struct.unpack_from('<Q', data, off + 8)[0]
            st_size = struct.unpack_from('<Q', data, off + 16)[0]
            name_end = data.find(b'\x00', dynstr_offset + st_name)
            name = data[dynstr_offset + st_name:name_end].decode('ascii', errors='replace')
            dynsym_entries.append((name, st_value, st_size, st_info))

    # Parse .rela.dyn (R_AARCH64_RELATIVE entries)
    relocations = []
    if rela_dyn_offset and rela_dyn_size:
        n_rela = rela_dyn_size // 24
        for i in range(n_rela):
            off = rela_dyn_offset + i * 24
            r_offset = struct.unpack_from('<Q', data, off)[0]
            r_info = struct.unpack_from('<Q', data, off + 8)[0]
            r_addend = struct.unpack_from('<q', data, off + 16)[0]  # signed
            r_type = r_info & 0xFFFFFFFF
            relocations.append((r_offset, r_type, r_addend))

    return data, load_segments, dynsym_entries, relocations


def elf_vma_to_file_offset(vma, load_segments):
    """Convert a VMA to file offset using ELF LOAD segments."""
    for seg in load_segments:
        seg_vma = seg["p_vaddr"]
        seg_end = seg_vma + seg["p_filesz"]
        if seg_vma <= vma < seg_end:
            return vma - seg_vma + seg["p_offset"]
    return None


def parse_elf_aot_info(so_path):
    """Parse an Android AOT .so and extract the MonoAotFileInfo.

    Returns (data, aot_info_dict, load_segments) or (None, None, None) on failure.
    The aot_info_dict is the same format as _validate_struct returns for Mach-O,
    so downstream code (resolve_method_addresses, dump_assembly) works unchanged.
    """
    data, load_segments, dynsym_entries, relocations = parse_elf(so_path)
    if data is None:
        return None, None, None

    # Find mono_aot_file_info symbol
    struct_vma = None
    for name, st_value, st_size, st_info in dynsym_entries:
        if name == 'mono_aot_file_info':
            struct_vma = st_value
            break

    if struct_vma is None:
        return None, None, None

    struct_file_off = elf_vma_to_file_offset(struct_vma, load_segments)
    if struct_file_off is None:
        return None, None, None

    # Read version
    version = struct.unpack_from('<I', data, struct_file_off)[0]
    if version < AOT_VERSION_MIN or version > AOT_VERSION_MAX:
        return None, None, None

    # Build relocation map: VMA -> addend (for R_AARCH64_RELATIVE entries)
    rela_map = {}
    for r_offset, r_type, r_addend in relocations:
        if r_type == R_AARCH64_RELATIVE:
            rela_map[r_offset] = r_addend

    def _read_ptr(field_offset):
        """Read a pointer field, resolving via relocation if zero."""
        field_vma = struct_vma + field_offset
        # First try relocation (Android zeros pointer fields)
        if field_vma in rela_map:
            return rela_map[field_vma]
        # Fall back to reading directly (shouldn't happen for Android but just in case)
        return struct.unpack_from('<Q', data, struct_file_off + field_offset)[0]

    # Try each layout until one validates
    for layout_key, layout in AOT_LAYOUTS.items():
        if struct_file_off + layout["datafile_size"] + 4 > len(data):
            continue

        # assembly_name pointer
        asm_ptr = _read_ptr(layout["assembly_name"])
        if asm_ptr == 0:
            continue
        asm_file_off = elf_vma_to_file_offset(asm_ptr, load_segments)
        if asm_file_off is None:
            continue
        asm_name = read_cstring(data, asm_file_off)
        if not asm_name or not all(32 <= ord(c) < 127 for c in asm_name):
            continue

        # nmethods
        nmethods = struct.unpack_from('<I', data, struct_file_off + layout["nmethods"])[0]
        if nmethods > 500000:
            continue

        # call_table_entry_size
        cts_offset = layout.get("call_table_entry_size")
        if cts_offset is not None:
            cts = struct.unpack_from('<I', data, struct_file_off + cts_offset)[0]
            # nmethods=0 assemblies (facades) may have cts=0 too
            if nmethods > 0 and cts not in (4, 8):
                continue
            if cts == 0:
                cts = 4
        else:
            cts = 4

        # method_addresses
        ma_ptr = _read_ptr(layout["method_addresses"])
        if ma_ptr == 0:
            continue
        ma_file_off = elf_vma_to_file_offset(ma_ptr, load_segments)
        if ma_file_off is None or ma_file_off + nmethods * cts > len(data):
            continue

        flags = struct.unpack_from('<I', data, struct_file_off + layout["flags"])[0]
        datafile_size = struct.unpack_from('<I', data, struct_file_off + layout["datafile_size"])[0]
        jit_start = _read_ptr(layout["jit_code_start"])
        jit_end = _read_ptr(layout["jit_code_end"])
        plt = _read_ptr(layout["plt"])
        plt_end = _read_ptr(layout["plt_end"])

        aot_info = {
            "struct_offset": struct_file_off,
            "version": version,
            "assembly_name": asm_name,
            "nmethods": nmethods,
            "flags": flags,
            "datafile_size": datafile_size,
            "method_addresses_ptr": ma_ptr,
            "method_addresses_off": ma_file_off,
            "jit_code_start": jit_start,
            "jit_code_end": jit_end,
            "plt_ptr": plt,
            "plt_end_ptr": plt_end,
            "call_table_entry_size": cts,
        }
        return data, aot_info, load_segments

    return None, None, None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def va_to_off(va, vm_base):
    return va - vm_base


def read_cstring(data, off):
    if off < 0 or off >= len(data):
        return None
    end = data.find(b'\x00', off)
    if end < 0 or end - off > 300:
        return None
    try:
        return data[off:end].decode('ascii')
    except (UnicodeDecodeError, ValueError):
        return None


# ---------------------------------------------------------------------------
# Auto-discovery of AOT layout
#
# Strategy:
#   1. Find all DLL-name strings in the binary (cstring / const sections).
#   2. For each string VA, search DATA segments for a pointer to it.
#   3. For each pointer hit, try every known layout's assembly_name offset
#      to compute a candidate struct start. Read the version uint32 there.
#   4. If the version is in our known-layouts table AND more cross-checks
#      pass, we have a match.
#   5. If the version is not in our table but is in a reasonable range,
#      try to heuristically discover the layout by probing field positions.
# ---------------------------------------------------------------------------

def _find_string_vas(data, vm_base, strings):
    """Return {string: VA} for each string found in the binary."""
    result = {}
    for s in strings:
        needle = s.encode('ascii') + b'\x00'
        pos = 0
        while True:
            idx = data.find(needle, pos)
            if idx < 0:
                break
            # Prefer the first match
            if s not in result:
                result[s] = vm_base + idx
            pos = idx + 1
    return result


def _find_ptr_refs(data, target_va, search_ranges):
    """Find all file offsets where an 8-byte pointer to target_va appears."""
    needle = struct.pack("<Q", target_va)
    refs = []
    for start, end in search_ranges:
        pos = start
        while pos < end:
            idx = data.find(needle, pos, end)
            if idx < 0:
                break
            if idx % 8 == 0:
                refs.append(idx)
            pos = idx + 8
    return refs


def _data_search_ranges(segments):
    """Return [(file_start, file_end), ...] for DATA segments."""
    ranges = []
    for name in ("__DATA_CONST", "__DATA"):
        seg = segments.get(name)
        if seg and seg["filesize"] > 0:
            ranges.append((seg["fileoff"], seg["fileoff"] + seg["filesize"]))
    return ranges


def _validate_struct(data, struct_off, layout, vm_base, expected_name=None):
    """Try to fully validate a MonoAotFileInfo at struct_off with the given layout."""
    lo = layout
    if struct_off + lo["datafile_size"] + 4 > len(data):
        return None
    if struct_off < 0:
        return None

    # Read version
    version = struct.unpack_from("<I", data, struct_off)[0]
    if version < AOT_VERSION_MIN or version > AOT_VERSION_MAX:
        return None

    # assembly_name pointer → valid ASCII string
    asm_ptr = struct.unpack_from("<Q", data, struct_off + lo["assembly_name"])[0]
    if asm_ptr == 0:
        return None
    asm_off = va_to_off(asm_ptr, vm_base)
    name = read_cstring(data, asm_off)
    if not name or not all(32 <= ord(c) < 127 for c in name):
        return None
    if expected_name and name != expected_name:
        return None

    # call_table_entry_size must be 4 (ARM64 BL) or 8 (AArch32 double-slot?)
    # Some very old layouts (v156/162) lack this field entirely → default to 4.
    cts_offset = lo.get("call_table_entry_size")
    if cts_offset is not None:
        cts = struct.unpack_from("<I", data, struct_off + cts_offset)[0]
        if cts not in (4, 8):
            return None
    else:
        cts = 4

    # nmethods must be sane
    nmethods = struct.unpack_from("<I", data, struct_off + lo["nmethods"])[0]
    if nmethods == 0 or nmethods > 500000:
        return None

    # method_addresses must point into the binary
    ma_ptr = struct.unpack_from("<Q", data, struct_off + lo["method_addresses"])[0]
    if ma_ptr == 0:
        return None
    ma_off = va_to_off(ma_ptr, vm_base)
    if ma_off < 0 or ma_off + nmethods * cts > len(data):
        return None

    flags = struct.unpack_from("<I", data, struct_off + lo["flags"])[0]
    datafile_size = struct.unpack_from("<I", data, struct_off + lo["datafile_size"])[0]
    jit_start = struct.unpack_from("<Q", data, struct_off + lo["jit_code_start"])[0]
    jit_end = struct.unpack_from("<Q", data, struct_off + lo["jit_code_end"])[0]
    plt = struct.unpack_from("<Q", data, struct_off + lo["plt"])[0]
    plt_end = struct.unpack_from("<Q", data, struct_off + lo["plt_end"])[0]

    return {
        "struct_offset": struct_off,
        "version": version,
        "assembly_name": name,
        "nmethods": nmethods,
        "flags": flags,
        "datafile_size": datafile_size,
        "method_addresses_ptr": ma_ptr,
        "method_addresses_off": ma_off,
        "jit_code_start": jit_start,
        "jit_code_end": jit_end,
        "plt_ptr": plt,
        "plt_end_ptr": plt_end,
        "call_table_entry_size": cts,
    }


def discover_aot_layout(data, vm_base, segments, dll_names):
    """Auto-discover the AOT struct version and layout.

    Returns (version, layout_dict, list_of_aot_infos) or exits on failure.
    """
    search_ranges = _data_search_ranges(segments)
    if not search_ranges:
        sys.exit("Error: No DATA segments found — is this a valid Mach-O?")

    # Find string VAs for a sample of DLL names
    sample = list(dll_names)[:30]  # Don't need all, just enough to probe
    string_vas = _find_string_vas(data, vm_base, sample)
    if not string_vas:
        sys.exit("Error: Could not find any assembly name strings in binary")

    # For each found string, locate pointer references and try known layouts.
    # We try every layout regardless of its key — the binary's actual version
    # may differ from the layout key (many versions share the same struct shape).
    for asm_name, str_va in string_vas.items():
        refs = _find_ptr_refs(data, str_va, search_ranges)
        for ref_off in refs:
            # Try each known layout
            for _layout_key, layout in AOT_LAYOUTS.items():
                struct_off = ref_off - layout["assembly_name"]
                info = _validate_struct(data, struct_off, layout, vm_base, expected_name=asm_name)
                if info:
                    actual_ver = info["version"]
                    print(f"  Detected AOT version {actual_ver} via '{asm_name}' "
                          f"(layout {_layout_key})")
                    return actual_ver, layout, None

            # Try heuristic: the pointer might be assembly_name at an unknown offset.
            # Read the uint32 at candidate positions before the pointer to find a
            # plausible version number.
            for asm_name_off in range(0xC0, 0x150, 8):
                struct_off = ref_off - asm_name_off
                if struct_off < 0 or struct_off % 8 != 0:
                    continue
                v = struct.unpack_from("<I", data, struct_off)[0]
                if v < AOT_VERSION_MIN or v > AOT_VERSION_MAX:
                    continue
                # Try multiple scalar patterns for this assembly_name offset
                for layout in _interpolate_layouts(asm_name_off):
                    info = _validate_struct(data, struct_off, layout, vm_base, expected_name=asm_name)
                    if info:
                        print(f"  Discovered AOT version {v} via '{asm_name}' "
                              f"(assembly_name at +0x{asm_name_off:x})")
                        return v, layout, None

    sys.exit("Error: Could not auto-detect AOT struct layout. "
             "No assembly name cross-references matched any known layout pattern.")


def _interpolate_layouts(asm_name_off):
    """Given an assembly_name offset, yield candidate layouts.

    The pointer section is stable (plt always follows assembly_name), but the
    scalar section varies across eras.  We try multiple scalar patterns.
    """
    plt_off = asm_name_off + 0x08
    scalars_start = asm_name_off + 0x38

    # Pattern 1: Layout D style — has plt_got_info_offset_base + llvm_got_size
    # (4 extra guint32s before nmethods compared to Pattern 2)
    yield {
        "jit_code_start":        0x30,
        "jit_code_end":          0x38,
        "method_addresses":      0x40,
        "assembly_name":         asm_name_off,
        "plt":                   plt_off,
        "plt_end":               plt_off + 0x08,
        "nmethods":              scalars_start + 0x14,
        "flags":                 scalars_start + 0x1C,
        "call_table_entry_size": scalars_start + 0x48,
        "datafile_size":         scalars_start + 0x50,
    }

    # Pattern 2: Layout B style — no plt_got_info_offset_base / llvm_got_size
    yield {
        "jit_code_start":        0x30,
        "jit_code_end":          0x38,
        "method_addresses":      0x40,
        "assembly_name":         asm_name_off,
        "plt":                   plt_off,
        "plt_end":               plt_off + 0x08,
        "nmethods":              scalars_start + 0x0C,
        "flags":                 scalars_start + 0x14,
        "call_table_entry_size": scalars_start + 0x40,
        "datafile_size":         scalars_start + 0x48,
    }

    # Pattern 3: Layout A style — no call_table_entry_size either
    yield {
        "jit_code_start":        0x30,
        "jit_code_end":          0x38,
        "method_addresses":      0x40,
        "assembly_name":         asm_name_off,
        "plt":                   plt_off,
        "plt_end":               plt_off + 0x08,
        "nmethods":              scalars_start + 0x0C,
        "flags":                 scalars_start + 0x14,
        "call_table_entry_size": None,
        "datafile_size":         scalars_start + 0x44,
    }


# ---------------------------------------------------------------------------
# Scan for all MonoAotFileInfo structs once we know the layout
# ---------------------------------------------------------------------------

def find_all_aot_infos(data, vm_base, segments, version, layout):
    """Scan DATA segments for all MonoAotFileInfo structs with the given version."""
    results = []
    version_bytes = struct.pack("<I", version)
    search_ranges = _data_search_ranges(segments)
    min_size = layout["datafile_size"] + 4

    for rstart, rend in search_ranges:
        pos = rstart
        while pos < rend:
            idx = data.find(version_bytes, pos, rend)
            if idx < 0:
                break
            if idx % 8 == 0 and idx + min_size <= len(data):
                info = _validate_struct(data, idx, layout, vm_base)
                if info:
                    results.append(info)
            pos = idx + 4

    return results


# ---------------------------------------------------------------------------
# ARM64 BL instruction decoding
# ---------------------------------------------------------------------------

def decode_bl_target(data, ins_off, ins_va):
    """Decode ARM64 B/BL instruction → target VA, or None."""
    ins = struct.unpack_from("<I", data, ins_off)[0]
    opcode = (ins >> 26) & 0x3f
    if opcode not in (0x25, 0x05):  # BL / B
        return None
    disp = ins & 0x3FFFFFF
    if disp & 0x2000000:
        disp -= 0x4000000
    return ins_va + disp * 4


def resolve_method_addresses(data, aot_info):
    """Return list of (method_index, target_va_or_None) for all nmethods entries."""
    ma_off = aot_info["method_addresses_off"]
    ma_va = aot_info["method_addresses_ptr"]
    entry_size = aot_info["call_table_entry_size"]
    n = aot_info["nmethods"]

    results = []
    for i in range(n):
        off = ma_off + i * entry_size
        va = ma_va + i * entry_size
        target = decode_bl_target(data, off, va)
        # Target pointing back to table start = sentinel for "not compiled"
        if target is not None and target != ma_va:
            results.append((i, target))
        else:
            results.append((i, None))
    return results


# ---------------------------------------------------------------------------
# Full .NET DLL metadata extraction (types + methods)
# ---------------------------------------------------------------------------

def extract_full_dll_metadata(dll_path):
    """Extract complete type and method metadata from a .NET DLL.

    Returns (types_list, methods_flat_list).
    """
    pe = dnfile.dnPE(dll_path)
    md = pe.net.mdtables

    if not md.MethodDef:
        pe.close()
        return [], []

    type_name_map = _build_type_name_map(md)

    def resolve_coded_type(coded_index):
        return type_name_map.get(coded_index, f"?{coded_index}")

    type_defs = list(md.TypeDef) if md.TypeDef else []
    type_refs = list(md.TypeRef) if md.TypeRef else []
    method_defs = list(md.MethodDef) if md.MethodDef else []
    field_defs = list(md.Field) if md.Field else []
    param_defs = list(md.Param) if md.Param else []

    num_types = len(type_defs)
    num_methods = len(method_defs)
    num_fields = len(field_defs)
    num_params = len(param_defs)

    # --- Build helper maps ---

    # Generic params: TypeDef row -> [name, ...]
    type_generic_params = {}
    method_generic_params = {}
    if md.GenericParam:
        for gp in md.GenericParam:
            gp_name = str(gp.Name) if gp.Name else "T"
            owner = gp.Owner
            if owner is None:
                continue
            # owner is a TypeOrMethodDef coded index with .row and .row_index
            owner_row = owner.row if hasattr(owner, 'row') else None
            owner_idx = _get_row_index(owner)
            if owner_row is not None and hasattr(owner_row, 'TypeName'):
                type_generic_params.setdefault(owner_idx, []).append(gp_name)
            elif owner_row is not None and (hasattr(owner_row, 'Rva') or hasattr(owner_row, 'ImplFlags')):
                method_generic_params.setdefault(owner_idx, []).append(gp_name)

    # Interfaces: TypeDef row -> [interface_name, ...]
    type_interfaces = {}
    if md.InterfaceImpl:
        for ii in md.InterfaceImpl:
            class_row = _get_row_index(ii.Class)
            if class_row is None:
                continue
            iface_name = _resolve_type_row_name(ii.Interface)
            if iface_name:
                type_interfaces.setdefault(class_row, []).append(iface_name)

    # Nested classes: nested_row -> enclosing_row
    nested_map = {}  # child typedef row -> parent typedef row
    children_map = {}  # parent typedef row -> [child rows]
    if md.NestedClass:
        for nc in md.NestedClass:
            nested_row = _get_row_index(nc.NestedClass)
            enclosing_row = _get_row_index(nc.EnclosingClass)
            if nested_row and enclosing_row:
                nested_map[nested_row] = enclosing_row
                children_map.setdefault(enclosing_row, []).append(nested_row)

    # Properties: TypeDef row -> [(prop_name, prop_type_str, prop_row), ...]
    type_properties = {}
    properties = list(md.Property) if md.Property else []
    if md.PropertyMap and properties:
        prop_maps = list(md.PropertyMap)
        for i, pm in enumerate(prop_maps):
            parent_row = pm.struct.Parent_Index
            prop_start = pm.struct.PropertyList_Index
            prop_end = (prop_maps[i + 1].struct.PropertyList_Index
                        if i + 1 < len(prop_maps) else len(properties) + 1)

            for pidx in range(prop_start, prop_end):
                if pidx - 1 < len(properties):
                    prop = properties[pidx - 1]
                    pname = str(prop.Name) if prop.Name else f"prop_{pidx}"
                    sig_data = _get_sig_bytes(prop, 'Type')
                    ptype = "???"
                    if sig_data:
                        parser = SigParser(sig_data, resolve_coded_type)
                        ptype = parser.parse_property_sig()
                    type_properties.setdefault(parent_row, []).append((pname, ptype, pidx))

    # MethodSemantics: property_row -> {"getter": bool, "setter": bool}
    property_accessors = {}
    if md.MethodSemantics:
        for ms in md.MethodSemantics:
            semantics = ms.struct.Semantics  # raw int
            assoc = ms.Association  # HasSemantics coded index
            if assoc is None:
                continue
            # Check if association points to Property table
            assoc_row = assoc.row if hasattr(assoc, 'row') else None
            assoc_table = assoc.table if hasattr(assoc, 'table') else None
            if assoc_table is None:
                continue
            table_name = type(assoc_table).__name__
            if 'Property' not in table_name:
                continue
            prop_row = _get_row_index(assoc)
            if prop_row:
                acc = property_accessors.setdefault(prop_row, {"getter": False, "setter": False})
                if semantics & MS_GETTER:
                    acc["getter"] = True
                if semantics & MS_SETTER:
                    acc["setter"] = True

    # Events: TypeDef row -> [(event_name, event_type_str), ...]
    type_events = {}
    events = list(md.Event) if md.Event else []
    if md.EventMap and events:
        event_maps = list(md.EventMap)
        for i, em in enumerate(event_maps):
            parent_row = em.struct.Parent_Index
            event_start = em.struct.EventList_Index
            event_end = (event_maps[i + 1].struct.EventList_Index
                         if i + 1 < len(event_maps) else len(events) + 1)

            for eidx in range(event_start, event_end):
                if eidx - 1 < len(events):
                    ev = events[eidx - 1]
                    ename = str(ev.Name) if ev.Name else f"event_{eidx}"
                    etype = _resolve_type_row_name(getattr(ev, 'EventType', None)) or "???"
                    type_events.setdefault(parent_row, []).append((ename, etype))

    # Constants: Field row -> value (for enum fields)
    field_constants = {}
    if md.Constant:
        for c in md.Constant:
            parent = c.Parent  # HasConstant coded index
            const_type = c.struct.Type
            if parent is None:
                continue
            # Check if parent points to Field table
            parent_table = parent.table if hasattr(parent, 'table') else None
            if parent_table is None:
                continue
            table_name = type(parent_table).__name__
            if 'Field' not in table_name:
                continue
            field_row = _get_row_index(parent)
            if field_row:
                val_data = _get_sig_bytes(c, 'Value')
                if val_data:
                    field_constants[field_row] = _decode_constant_value(const_type, val_data)

    # --- Process each TypeDef ---

    types = []
    methods_flat = []

    for i, td in enumerate(type_defs):
        td_row = i + 1
        ns = str(td.TypeNamespace) if td.TypeNamespace else ""
        tname = str(td.TypeName)
        full_name = f"{ns}.{tname}" if ns else tname

        # Skip <Module> pseudo-type
        if tname == "<Module>":
            continue

        # Compiler-generated types (async state machines, closures, etc.)
        # still need their methods in the flat list for address mapping,
        # but should not appear as types in the output.
        is_compiler_generated = (tname.startswith("<") or ">d__" in tname)

        # Flags
        td_flags = td.struct.Flags
        is_nested = td_row in nested_map

        # Base type
        base_type_name = _resolve_type_row_name(td.Extends)

        kind = _type_kind(td_flags, base_type_name)
        visibility = _visibility_str_type(td_flags, is_nested)
        modifiers = _type_modifiers_str(td_flags, kind)

        # Generic params
        gen_params = type_generic_params.get(td_row, [])

        # Interfaces
        ifaces = type_interfaces.get(td_row, [])

        # --- Fields ---
        field_start = td.struct.FieldList_Index
        field_end = (type_defs[i + 1].struct.FieldList_Index
                     if i + 1 < num_types else num_fields + 1)

        fields_info = []
        for fidx in range(field_start, field_end):
            if fidx - 1 >= num_fields:
                break
            fd = field_defs[fidx - 1]
            fd_flags = fd.struct.Flags
            fd_name = str(fd.Name) if fd.Name else f"field_{fidx}"

            # Parse field type from signature
            fd_sig = _get_sig_bytes(fd, 'Signature')
            fd_type = "???"
            if fd_sig:
                parser = SigParser(fd_sig, resolve_coded_type)
                fd_type = parser.parse_field_sig()

            is_static = bool(fd_flags & FD_STATIC)
            is_readonly = bool(fd_flags & FD_INIT_ONLY)
            is_const = bool(fd_flags & FD_LITERAL)
            const_val = field_constants.get(fidx)

            fields_info.append({
                "name": fd_name,
                "type": fd_type,
                "visibility": _visibility_str_field(fd_flags),
                "isStatic": is_static,
                "isReadonly": is_readonly,
                "isConst": is_const,
                "constValue": const_val,
            })

        # --- Methods ---
        method_start = td.struct.MethodList_Index
        method_end = (type_defs[i + 1].struct.MethodList_Index
                      if i + 1 < num_types else num_methods + 1)

        methods_info = []
        for midx in range(method_start, method_end):
            if midx - 1 >= num_methods:
                break
            m = method_defs[midx - 1]
            md_flags = m.struct.Flags
            m_name = str(m.Name)
            m_rva = m.Rva

            # Parse method signature
            m_sig = _get_sig_bytes(m, 'Signature')
            ret_type = "???"
            param_types = []
            gen_count = 0
            if m_sig:
                parser = SigParser(m_sig, resolve_coded_type)
                ret_type, param_types, gen_count = parser.parse_method_sig()

            # Get parameter names from Param table
            param_start_idx = m.struct.ParamList_Index
            param_end_idx = (method_defs[midx].struct.ParamList_Index
                             if midx < num_methods else num_params + 1)

            param_names = {}
            for pidx in range(param_start_idx, param_end_idx):
                if pidx - 1 < num_params:
                    p = param_defs[pidx - 1]
                    seq = p.struct.Sequence
                    p_name = str(p.Name) if p.Name else None
                    if seq > 0 and p_name:
                        param_names[seq] = p_name

            # Build parameter list
            params = []
            for pi, pt in enumerate(param_types):
                p_name = param_names.get(pi + 1, f"param{pi}")
                params.append({"name": p_name, "type": pt})

            # Method generic params
            m_gen_params = method_generic_params.get(midx, [])

            method_info = {
                "name": m_name,
                "returnType": ret_type,
                "parameters": params,
                "visibility": _visibility_str_method(md_flags),
                "isStatic": bool(md_flags & MD_STATIC),
                "isVirtual": bool(md_flags & MD_VIRTUAL),
                "isAbstract": bool(md_flags & MD_ABSTRACT),
                "isFinal": bool(md_flags & MD_FINAL),
                "token": f"0x{0x06000000 | midx:08x}",
                "methodIndex": midx - 1,
                "rva": m_rva,
                "genericParams": m_gen_params,
            }
            methods_info.append(method_info)

            # Also add to flat methods list (backward compat)
            methods_flat.append({
                "method_index": midx - 1,
                "token": 0x06000000 | midx,
                "name": m_name,
                "type": full_name,
                "rva": m_rva,
                "returnType": ret_type,
                "parameters": params,
            })

        # --- Properties ---
        props_info = []
        for pname, ptype, prop_row in type_properties.get(td_row, []):
            acc = property_accessors.get(prop_row, {"getter": False, "setter": False})
            props_info.append({
                "name": pname,
                "type": ptype,
                "hasGetter": acc["getter"],
                "hasSetter": acc["setter"],
            })

        # --- Events ---
        events_info = []
        for ename, etype in type_events.get(td_row, []):
            events_info.append({"name": ename, "type": etype})

        # Skip compiler-generated types from type output
        if is_compiler_generated:
            continue

        # Build type info
        type_info = {
            "namespace": ns,
            "name": tname,
            "fullName": full_name,
            "typeDefIndex": td_row,
            "token": f"0x{0x02000000 | td_row:08x}",
            "kind": kind,
            "visibility": visibility,
            "modifiers": modifiers,
            "baseType": base_type_name,
            "interfaces": ifaces,
            "genericParams": gen_params,
            "isNested": is_nested,
            "nestedIn": nested_map.get(td_row),
            "fields": fields_info,
            "properties": props_info,
            "events": events_info,
            "methods": methods_info,
        }
        types.append(type_info)

    pe.close()
    return types, methods_flat


# ---------------------------------------------------------------------------
# Per-assembly processing
# ---------------------------------------------------------------------------

def dump_assembly(data, vm_base, aot_info, dll_path, aotdata_path):
    assembly_name = aot_info["assembly_name"]
    types, methods_flat = extract_full_dll_metadata(dll_path)
    if not methods_flat:
        return [], []

    address_table = resolve_method_addresses(data, aot_info)

    if aotdata_path and os.path.exists(aotdata_path):
        actual_size = os.path.getsize(aotdata_path)
        if actual_size != aot_info["datafile_size"]:
            print(f"  WARNING: {assembly_name} aotdata size mismatch: "
                  f"expected {aot_info['datafile_size']}, got {actual_size}")

    # Annotate methods with native addresses
    method_address_map = {}  # method_index -> native_va
    compiled = 0
    for method in methods_flat:
        idx = method["method_index"]
        target_va = address_table[idx][1] if idx < len(address_table) else None
        method["nativeAddress"] = f"0x{target_va:x}" if target_va else None
        method["isCompiled"] = target_va is not None
        method["assembly"] = assembly_name
        if target_va:
            compiled += 1
            method_address_map[idx] = target_va

    # Also annotate methods inside type info
    for t in types:
        t["assembly"] = assembly_name
        for m in t["methods"]:
            idx = m["methodIndex"]
            target_va = method_address_map.get(idx)
            m["nativeAddress"] = f"0x{target_va:x}" if target_va else None
            m["isCompiled"] = target_va is not None

    # Build flat entries for backward compat JSON
    flat_entries = []
    for method in methods_flat:
        flat_entries.append({
            "assembly": assembly_name,
            "type": method["type"],
            "method": method["name"],
            "returnType": method.get("returnType", "???"),
            "parameters": method.get("parameters", []),
            "token": f"0x{method['token']:08x}",
            "methodIndex": method["method_index"],
            "nativeAddress": method.get("nativeAddress"),
            "isCompiled": method.get("isCompiled", False),
        })

    print(f"  {assembly_name}: {compiled}/{len(methods_flat)} methods compiled, "
          f"{len(types)} types "
          f"(AOT table: {aot_info['nmethods']} entries)")
    return flat_entries, types


# ---------------------------------------------------------------------------
# dump.cs generation (IL2CppDumper-style output)
# ---------------------------------------------------------------------------

def write_dump_cs(all_types, output_path):
    """Generate a dump.cs file with full type definitions, similar to IL2CppDumper."""
    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)

    # Group types by assembly, then namespace
    # Build nested type tree
    nested_set = set()
    children_map = {}
    type_by_key = {}

    for t in all_types:
        key = (t.get("assembly", ""), t["typeDefIndex"])
        type_by_key[key] = t
        if t.get("isNested"):
            nested_set.add(key)

    for t in all_types:
        if t.get("nestedIn"):
            parent_key = (t.get("assembly", ""), t["nestedIn"])
            children_map.setdefault(parent_key, []).append(t)

    lines = []
    lines.append("// Generated by xamarin_aot_dumper.py")
    lines.append("// Type definitions extracted from .NET metadata")
    lines.append("")

    # Group top-level types by assembly and namespace
    assembly_ns_types = {}
    for t in all_types:
        key = (t.get("assembly", ""), t["typeDefIndex"])
        if key in nested_set:
            continue  # Skip nested types at top level
        asm = t.get("assembly", "")
        ns = t.get("namespace", "")
        assembly_ns_types.setdefault(asm, {}).setdefault(ns, []).append(t)

    for asm_name in sorted(assembly_ns_types.keys()):
        lines.append(f"// =========================================================================")
        lines.append(f"// Assembly: {asm_name}")
        lines.append(f"// =========================================================================")
        lines.append("")

        ns_types = assembly_ns_types[asm_name]
        for ns in sorted(ns_types.keys()):
            if ns:
                lines.append(f"// Namespace: {ns}")
                lines.append("")

            for t in ns_types[ns]:
                _emit_type(lines, t, children_map, 0)
                lines.append("")

    with open(output_path, "w") as f:
        f.write("\n".join(lines))

    print(f"dump.cs written to {output_path} ({len(all_types)} types)")


def _emit_type(lines, t, children_map, indent):
    """Emit a single type definition in C# style."""
    pad = "\t" * indent
    kind = t["kind"]
    visibility = t.get("visibility", "")
    modifiers = t.get("modifiers", "")
    name = t["name"]
    gen_params = t.get("genericParams", [])
    base_type = t.get("baseType")
    ifaces = t.get("interfaces", [])
    td_index = t.get("typeDefIndex", 0)
    assembly = t.get("assembly", "")

    # Build declaration line
    parts = []
    if visibility:
        parts.append(visibility)
    if modifiers:
        parts.append(modifiers)
    parts.append(kind)

    # Type name with generic params
    type_name = name
    if gen_params:
        type_name += f"<{', '.join(gen_params)}>"
    parts.append(type_name)

    # Inheritance
    inherits = []
    if base_type and base_type not in ("System.Object", "System.ValueType", "System.Enum"):
        inherits.append(_short_name(base_type))
    inherits.extend(_short_name(i) for i in ifaces)

    decl = " ".join(parts)
    if inherits:
        decl += " : " + ", ".join(inherits)
    decl += f" // TypeDefIndex: {td_index}"

    lines.append(f"{pad}{decl}")
    lines.append(f"{pad}{{")

    # Enum values
    if kind == "enum":
        _emit_enum_fields(lines, t, indent + 1)
    else:
        # Fields
        fields = t.get("fields", [])
        if fields:
            lines.append(f"{pad}\t// Fields")
            for f in fields:
                if kind == "enum" and f["name"] == "value__":
                    continue
                _emit_field(lines, f, indent + 1)
            lines.append("")

        # Properties
        props = t.get("properties", [])
        if props:
            lines.append(f"{pad}\t// Properties")
            for p in props:
                _emit_property(lines, p, indent + 1)
            lines.append("")

        # Events
        events = t.get("events", [])
        if events:
            lines.append(f"{pad}\t// Events")
            for e in events:
                _emit_event(lines, e, indent + 1)
            lines.append("")

        # Methods
        methods = t.get("methods", [])
        if methods:
            lines.append(f"{pad}\t// Methods")
            for m in methods:
                _emit_method(lines, m, indent + 1)
            lines.append("")

    # Nested types
    key = (t.get("assembly", ""), t["typeDefIndex"])
    nested = children_map.get(key, [])
    for nt in nested:
        _emit_type(lines, nt, children_map, indent + 1)
        lines.append("")

    lines.append(f"{pad}}}")


def _emit_enum_fields(lines, t, indent):
    """Emit enum member values."""
    pad = "\t" * indent
    fields = t.get("fields", [])
    for f in fields:
        if f["name"] == "value__":
            continue
        if not f.get("isConst"):
            continue
        val = f.get("constValue")
        if val is not None:
            lines.append(f"{pad}{f['name']} = {val},")
        else:
            lines.append(f"{pad}{f['name']},")


def _emit_field(lines, f, indent):
    pad = "\t" * indent
    parts = []
    vis = f.get("visibility", "")
    if vis:
        parts.append(vis)
    if f.get("isConst"):
        parts.append("const")
    elif f.get("isStatic"):
        parts.append("static")
    if f.get("isReadonly"):
        parts.append("readonly")
    parts.append(f["type"])
    parts.append(f"{f['name']};")

    decl = " ".join(parts)
    if f.get("isConst") and f.get("constValue") is not None:
        decl = decl.rstrip(";") + f" = {f['constValue']};"
    lines.append(f"{pad}{decl}")


def _emit_property(lines, p, indent):
    pad = "\t" * indent
    accessors = []
    if p.get("hasGetter"):
        accessors.append("get;")
    if p.get("hasSetter"):
        accessors.append("set;")
    acc_str = " ".join(accessors)
    lines.append(f"{pad}{p['type']} {p['name']} {{ {acc_str} }}")


def _emit_event(lines, e, indent):
    pad = "\t" * indent
    lines.append(f"{pad}event {e['type']} {e['name']};")


def _emit_method(lines, m, indent):
    pad = "\t" * indent

    # Address comment
    addr = m.get("nativeAddress")
    if addr:
        lines.append(f"{pad}// RVA: 0x{m.get('rva', 0):X} VA: {addr}")
    else:
        lines.append(f"{pad}// RVA: 0x{m.get('rva', 0):X} (not compiled)")

    parts = []
    vis = m.get("visibility", "")
    if vis:
        parts.append(vis)
    if m.get("isStatic"):
        parts.append("static")
    if m.get("isAbstract"):
        parts.append("abstract")
    elif m.get("isVirtual"):
        parts.append("virtual")
    if m.get("isFinal") and m.get("isVirtual"):
        parts.append("override")

    # Generic params
    gen_params = m.get("genericParams", [])
    ret = m.get("returnType", "void")
    parts.append(ret)
    method_name = m["name"]
    if gen_params:
        method_name += f"<{', '.join(gen_params)}>"

    # Parameters
    params = m.get("parameters", [])
    param_strs = [f"{p['type']} {p['name']}" for p in params]
    sig = f"{method_name}({', '.join(param_strs)})"
    parts.append(sig)

    lines.append(f"{pad}{' '.join(parts)} {{ }}")
    lines.append("")


def _short_name(full_name):
    """Convert System.Collections.Generic.List`1 to List."""
    if not full_name:
        return full_name
    # Remove namespace
    name = full_name.rsplit('.', 1)[-1] if '.' in full_name else full_name
    # Remove backtick generic arity
    if '`' in name:
        name = name.split('`')[0]
    return name


# ---------------------------------------------------------------------------
# Output script generators (data-driven — read from JSON at runtime)
# ---------------------------------------------------------------------------

GHIDRA_TEMPLATE = r'''# Ghidra script: Rename functions from Xamarin AOT dump
# Usage: Run in Ghidra Script Manager. Set DUMP_PATH below or pass via
#        script arguments.
#
# Auto-generated by xamarin_aot_dumper.py

import json
from ghidra.program.model.symbol import SourceType

DUMP_PATH = "{json_path}"  # <-- adjust if needed

with open(DUMP_PATH) as f:
    dump = json.load(f)

fm = currentProgram.getFunctionManager()
af = currentProgram.getAddressFactory()

renamed = 0
skipped = 0

for entry in dump["methods"]:
    if not entry["isCompiled"]:
        continue
    addr_str = entry["nativeAddress"]
    full_name = entry["type"] + "::" + entry["method"]
    safe_name = full_name.replace("<", "_").replace(">", "_").replace("`", "_")
    safe_name = safe_name.replace("|", "_").replace(" ", "_")

    addr = af.getAddress(addr_str)
    func = fm.getFunctionAt(addr)
    if func is None:
        func = createFunction(addr, safe_name)
    if func is not None:
        func.setName(safe_name, SourceType.USER_DEFINED)
        func.setComment(full_name + " [" + entry["assembly"] + "] " + entry["token"])
        renamed += 1
    else:
        skipped += 1

print("Renamed %d functions, skipped %d" % (renamed, skipped))
'''

IDA_TEMPLATE = r'''# IDA Python script: Rename functions from Xamarin AOT dump
# Usage: File → Script File in IDA. Set DUMP_PATH below.
#
# Auto-generated by xamarin_aot_dumper.py

import json
import idc

try:
    import ida_name
    FORCE_FLAG = ida_name.SN_FORCE
except ImportError:
    FORCE_FLAG = getattr(idc, "SN_FORCE", 0)

DUMP_PATH = "{json_path}"  # <-- adjust if needed

with open(DUMP_PATH) as f:
    dump = json.load(f)

renamed = 0
skipped = 0

for entry in dump["methods"]:
    if not entry["isCompiled"]:
        continue
    addr = int(entry["nativeAddress"], 16)
    full_name = entry["type"] + "::" + entry["method"]
    safe_name = full_name.replace("<", "_").replace(">", "_").replace("`", "_")
    safe_name = safe_name.replace("|", "_").replace(" ", "_")

    if idc.set_name(addr, safe_name, FORCE_FLAG):
        idc.set_func_cmt(addr, full_name + " [" + entry["assembly"] + "]", 1)
        renamed += 1
    else:
        skipped += 1

print("Renamed %d functions, skipped %d" % (renamed, skipped))
'''


def write_ghidra_script(output_path, json_path):
    with open(output_path, "w") as f:
        f.write(GHIDRA_TEMPLATE.format(json_path=json_path))
    print(f"Ghidra script written to {output_path}")


def write_ida_script(output_path, json_path):
    with open(output_path, "w") as f:
        f.write(IDA_TEMPLATE.format(json_path=json_path))
    print(f"IDA script written to {output_path}")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def _process_android(args):
    """Process Android AOT binaries (directory of libaot-*.dll.so + .dll files)."""
    android_dir = Path(args.android)
    if not android_dir.is_dir():
        sys.exit(f"Error: Android directory not found: {android_dir}")

    # Collect libaot-*.dll.so files
    so_files = {}
    for f in android_dir.glob("libaot-*.dll.so"):
        # libaot-AssemblyName.dll.so -> AssemblyName
        asm_name = f.name[len("libaot-"):-len(".dll.so")]
        so_files[asm_name] = f

    if not so_files:
        sys.exit("Error: No libaot-*.dll.so files found in the directory")

    # Collect .dll files
    dll_files = {f.stem: f for f in android_dir.glob("*.dll")}

    # Check for XABA blob and extract DLLs that aren't standalone
    xaba_dlls = {}  # assembly_stem -> bytes (in-memory DLLs from XABA)
    missing_dlls = set(so_files.keys()) - set(dll_files.keys())
    if missing_dlls:
        blob_files = list(android_dir.glob("libassemblies*.blob.so"))
        if blob_files:
            print(f"Extracting DLLs from XABA blob ({len(missing_dlls)} missing)...")
            for blob_path in blob_files:
                extracted = extract_dlls_from_xaba(str(blob_path))
                for stem, dll_bytes in extracted.items():
                    if stem in missing_dlls and stem not in xaba_dlls:
                        xaba_dlls[stem] = dll_bytes
            if xaba_dlls:
                print(f"  Extracted {len(xaba_dlls)} DLLs from XABA blob")

    print(f"Found {len(so_files)} AOT .so files, {len(dll_files)} DLLs"
          + (f" (+{len(xaba_dlls)} from XABA)" if xaba_dlls else ""))

    filter_assemblies = set(args.assemblies.split(",")) if args.assemblies else None

    all_entries = []
    all_types = []
    stats = {"total_assemblies": 0, "total_methods": 0, "total_compiled": 0, "total_types": 0}
    detected_version = None

    for asm_name in sorted(so_files):
        if filter_assemblies and asm_name not in filter_assemblies:
            continue

        # Resolve DLL: prefer standalone file, fall back to XABA extraction
        dll_path = dll_files.get(asm_name)
        xaba_dll_bytes = xaba_dlls.get(asm_name) if dll_path is None else None
        if dll_path is None and xaba_dll_bytes is None:
            print(f"  WARNING: No DLL found for {asm_name}, skipping")
            continue

        so_path = so_files[asm_name]
        so_data, aot_info, load_segments = parse_elf_aot_info(str(so_path))
        if aot_info is None:
            print(f"  WARNING: Could not parse AOT info from {so_path.name}, skipping")
            continue

        if detected_version is None:
            detected_version = aot_info["version"]
            print(f"Detected AOT version: {detected_version}")

        # Extract metadata from DLL (file or in-memory XABA bytes)
        if dll_path:
            types, methods_flat = extract_full_dll_metadata(str(dll_path))
        else:
            # Write XABA-extracted bytes to temp file for dnfile
            with tempfile.NamedTemporaryFile(suffix='.dll', delete=False) as tmp:
                tmp.write(xaba_dll_bytes)
                tmp_path = tmp.name
            try:
                types, methods_flat = extract_full_dll_metadata(tmp_path)
            finally:
                os.unlink(tmp_path)
        if not methods_flat:
            continue

        address_table = resolve_method_addresses(so_data, aot_info)

        # Annotate methods with native addresses
        method_address_map = {}
        compiled = 0
        for method in methods_flat:
            idx = method["method_index"]
            target_va = address_table[idx][1] if idx < len(address_table) else None
            method["nativeAddress"] = f"0x{target_va:x}" if target_va else None
            method["isCompiled"] = target_va is not None
            method["assembly"] = asm_name
            if target_va:
                compiled += 1
                method_address_map[idx] = target_va

        # Annotate methods inside type info
        for t in types:
            t["assembly"] = asm_name
            t["soFile"] = so_path.name
            for m in t["methods"]:
                idx = m["methodIndex"]
                target_va = method_address_map.get(idx)
                m["nativeAddress"] = f"0x{target_va:x}" if target_va else None
                m["isCompiled"] = target_va is not None

        # Build flat entries
        flat_entries = []
        for method in methods_flat:
            flat_entries.append({
                "assembly": asm_name,
                "soFile": so_path.name,
                "type": method["type"],
                "method": method["name"],
                "returnType": method.get("returnType", "???"),
                "parameters": method.get("parameters", []),
                "token": f"0x{method['token']:08x}",
                "methodIndex": method["method_index"],
                "nativeAddress": method.get("nativeAddress"),
                "isCompiled": method.get("isCompiled", False),
            })

        print(f"  {asm_name}: {compiled}/{len(methods_flat)} methods compiled, "
              f"{len(types)} types "
              f"(AOT table: {aot_info['nmethods']} entries)")

        all_entries.extend(flat_entries)
        all_types.extend(types)
        stats["total_assemblies"] += 1
        stats["total_methods"] += len(flat_entries)
        stats["total_compiled"] += compiled
        stats["total_types"] += len(types)

    # Write JSON
    out_path = os.path.abspath(args.out)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)

    output = {
        "generatedBy": "xamarin_aot_dumper.py",
        "platform": "android",
        "directory": str(android_dir),
        "aotVersion": detected_version,
        "stats": stats,
        "types": all_types,
        "methods": all_entries,
    }
    with open(out_path, "w") as f:
        json.dump(output, f, indent=2)

    print(f"\nOutput written to {out_path}")
    print(f"  Assemblies: {stats['total_assemblies']}")
    print(f"  Types:      {stats['total_types']}")
    print(f"  Methods:    {stats['total_methods']}")
    print(f"  Compiled:   {stats['total_compiled']}")

    # Optional outputs
    if args.dump_cs:
        write_dump_cs(all_types, args.dump_cs)
    if args.ghidra:
        write_ghidra_script(args.ghidra, out_path)
    if args.ida:
        write_ida_script(args.ida, out_path)


def main():
    parser = argparse.ArgumentParser(
        description="Xamarin AOT Dumper — Static Binary Annotator")

    # Platform selection (mutually exclusive)
    platform = parser.add_mutually_exclusive_group(required=True)
    platform.add_argument("--app",
                          help="Path to iOS .app bundle directory")
    platform.add_argument("--android",
                          help="Path to directory containing libaot-*.dll.so and .dll files "
                               "(extracted from APK lib/arm64-v8a/)")

    parser.add_argument("--out", required=True,
                        help="Output JSON file path")
    parser.add_argument("--ghidra",
                        help="Generate Ghidra rename script (reads JSON at runtime)")
    parser.add_argument("--ida",
                        help="Generate IDA rename script (reads JSON at runtime)")
    parser.add_argument("--dump-cs",
                        help="Generate dump.cs with full type definitions (IL2CppDumper-style)")
    parser.add_argument("--assemblies",
                        help="Comma-separated assembly names to process (default: all)")
    parser.add_argument("--binary",
                        help="Override: path to main Mach-O binary (iOS only, auto-detected if omitted)")
    args = parser.parse_args()

    if args.android:
        _process_android(args)
        return

    # ---- iOS flow ----
    app_dir = Path(args.app)
    if not app_dir.is_dir():
        sys.exit(f"Error: App directory not found: {app_dir}")

    # ---- locate main binary ----
    if args.binary:
        main_binary = Path(args.binary)
    else:
        macho_magics = {0xFEEDFACE, 0xFEEDFACF, 0xCAFEBABE, 0xBEBAFECA}
        main_binary = None
        for f in app_dir.iterdir():
            if not f.is_file() or f.name.startswith(".") or f.stat().st_size < 16:
                continue
            with open(f, "rb") as fh:
                magic = struct.unpack("<I", fh.read(4))[0]
            if magic in macho_magics:
                if main_binary is None or f.stat().st_size > main_binary.stat().st_size:
                    main_binary = f
        if main_binary is None:
            sys.exit("Error: No Mach-O binary found in app bundle. "
                     "Use --binary to specify it explicitly.")

    print(f"Main binary: {main_binary}")
    print(f"Binary size: {main_binary.stat().st_size / 1024 / 1024:.1f} MB")

    # ---- collect DLLs and aotdata files ----
    dll_files = {f.stem: f for f in app_dir.glob("*.dll")}
    aotdata_files = {f.name.replace(".aotdata.arm64", ""): f
                     for f in app_dir.glob("*.aotdata.arm64")}
    print(f"Found {len(dll_files)} DLLs, {len(aotdata_files)} aotdata files")

    filter_assemblies = set(args.assemblies.split(",")) if args.assemblies else None

    # ---- parse Mach-O ----
    print("\nParsing Mach-O binary...")
    binary_data, vm_base, segments = parse_macho(str(main_binary))
    print(f"VM base: 0x{vm_base:x}")

    # ---- auto-detect AOT layout ----
    print("Auto-detecting AOT struct layout...")
    version, layout, _ = discover_aot_layout(
        binary_data, vm_base, segments, set(dll_files.keys()))

    # ---- find all MonoAotFileInfo structs ----
    print(f"Scanning for all MonoAotFileInfo v{version} structs...")
    aot_infos = find_all_aot_infos(binary_data, vm_base, segments, version, layout)
    print(f"Found {len(aot_infos)} AOT modules")

    # De-duplicate by assembly name (keep the one with more methods)
    aot_by_name = {}
    for info in aot_infos:
        name = info["assembly_name"]
        if name not in aot_by_name or info["nmethods"] > aot_by_name[name]["nmethods"]:
            aot_by_name[name] = info

    # ---- process assemblies ----
    all_entries = []
    all_types = []
    stats = {"total_assemblies": 0, "total_methods": 0, "total_compiled": 0, "total_types": 0}

    for asm_name in sorted(aot_by_name):
        if filter_assemblies and asm_name not in filter_assemblies:
            continue
        dll_path = dll_files.get(asm_name)
        if dll_path is None:
            continue
        aotdata_path = aotdata_files.get(asm_name)

        entries, types = dump_assembly(
            binary_data, vm_base, aot_by_name[asm_name],
            str(dll_path), str(aotdata_path) if aotdata_path else None)
        all_entries.extend(entries)
        all_types.extend(types)
        stats["total_assemblies"] += 1
        stats["total_methods"] += len(entries)
        stats["total_compiled"] += sum(1 for e in entries if e["isCompiled"])
        stats["total_types"] += len(types)

    # ---- write JSON ----
    out_path = os.path.abspath(args.out)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)

    output = {
        "generatedBy": "xamarin_aot_dumper.py",
        "platform": "ios",
        "binary": str(main_binary),
        "aotVersion": version,
        "vmBase": f"0x{vm_base:x}",
        "stats": stats,
        "types": all_types,
        "methods": all_entries,
    }
    with open(out_path, "w") as f:
        json.dump(output, f, indent=2)

    print(f"\nOutput written to {out_path}")
    print(f"  Assemblies: {stats['total_assemblies']}")
    print(f"  Types:      {stats['total_types']}")
    print(f"  Methods:    {stats['total_methods']}")
    print(f"  Compiled:   {stats['total_compiled']}")

    # ---- optional dump.cs ----
    if args.dump_cs:
        write_dump_cs(all_types, args.dump_cs)

    # ---- optional scripts (tiny — they read JSON at runtime) ----
    if args.ghidra:
        write_ghidra_script(args.ghidra, out_path)
    if args.ida:
        write_ida_script(args.ida, out_path)


if __name__ == "__main__":
    main()
