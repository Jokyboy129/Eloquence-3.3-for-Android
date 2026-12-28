#!/usr/bin/env python3
"""
Static x86-32 PE DLL -> C AOT Recompiler for Eloquence 3.3.
Uses iced-x86 to decode reachable x86-32 + x87 instructions and emit
fast, self-contained C functions compiled by Clang/GCC for ARM64 or x86_64.
"""

import os
import sys
import struct
import argparse
import collections
from iced_x86 import Decoder, FlowControl, Mnemonic, OpKind, Register, MemorySize

PRIV_OR_INVALID = {
    Mnemonic.INVALID, Mnemonic.HLT, Mnemonic.IN, Mnemonic.OUT,
    Mnemonic.INSB, Mnemonic.INSW, Mnemonic.INSD,
    Mnemonic.OUTSB, Mnemonic.OUTSW, Mnemonic.OUTSD,
    Mnemonic.ARPL, Mnemonic.BOUND, Mnemonic.IRETD, Mnemonic.IRET,
    Mnemonic.CLI, Mnemonic.STI, Mnemonic.LDS, Mnemonic.LES,
    Mnemonic.LFS, Mnemonic.LGS, Mnemonic.LSS, Mnemonic.SLDT,
    Mnemonic.XBEGIN, Mnemonic.INT1, Mnemonic.INTO,
    Mnemonic.AAA, Mnemonic.AAD, Mnemonic.AAM, Mnemonic.AAS,
    Mnemonic.DAA, Mnemonic.DAS, Mnemonic.SALC, Mnemonic.RETF,
    Mnemonic.PUNPCKHDQ,
}

REG32_MAP = {
    Register.EAX: "cpu->eax", Register.ECX: "cpu->ecx",
    Register.EDX: "cpu->edx", Register.EBX: "cpu->ebx",
    Register.ESP: "cpu->esp", Register.EBP: "cpu->ebp",
    Register.ESI: "cpu->esi", Register.EDI: "cpu->edi",
}
REG16_READ = {
    Register.AX: "(uint16_t)cpu->eax", Register.CX: "(uint16_t)cpu->ecx",
    Register.DX: "(uint16_t)cpu->edx", Register.BX: "(uint16_t)cpu->ebx",
    Register.SP: "(uint16_t)cpu->esp", Register.BP: "(uint16_t)cpu->ebp",
    Register.SI: "(uint16_t)cpu->esi", Register.DI: "(uint16_t)cpu->edi",
}
REG16_WRITE = {
    Register.AX: "set_ax", Register.CX: "set_cx",
    Register.DX: "set_dx", Register.BX: "set_bx",
    Register.SP: "set_sp", Register.BP: "set_bp",
    Register.SI: "set_si", Register.DI: "set_di",
}
REG8_READ = {
    Register.AL: "(uint8_t)cpu->eax",       Register.AH: "(uint8_t)(cpu->eax >> 8)",
    Register.CL: "(uint8_t)cpu->ecx",       Register.CH: "(uint8_t)(cpu->ecx >> 8)",
    Register.DL: "(uint8_t)cpu->edx",       Register.DH: "(uint8_t)(cpu->edx >> 8)",
    Register.BL: "(uint8_t)cpu->ebx",       Register.BH: "(uint8_t)(cpu->ebx >> 8)",
}
REG8_WRITE = {
    Register.AL: "set_al", Register.AH: "set_ah",
    Register.CL: "set_cl", Register.CH: "set_ch",
    Register.DL: "set_dl", Register.DH: "set_dh",
    Register.BL: "set_bl", Register.BH: "set_bh",
}
ST_REGS = {
    Register.ST0: 0, Register.ST1: 1, Register.ST2: 2, Register.ST3: 3,
    Register.ST4: 4, Register.ST5: 5, Register.ST6: 6, Register.ST7: 7,
}

def reg_bits(r):
    if r in REG32_MAP: return 32
    if r in REG16_READ: return 16
    if r in REG8_READ: return 8
    return 0

def mem_bits(insn):
    ms = insn.memory_size
    if ms in (MemorySize.UINT8, MemorySize.INT8): return 8
    if ms in (MemorySize.UINT16, MemorySize.INT16, MemorySize.SEG_PTR16): return 16
    if ms in (MemorySize.UINT32, MemorySize.INT32, MemorySize.FLOAT32): return 32
    if ms in (MemorySize.UINT64, MemorySize.INT64, MemorySize.FLOAT64): return 64
    if ms in (MemorySize.FLOAT80, MemorySize.BCD): return 80
    return 32

def op_bits(insn, idx):
    k = insn.op_kind(idx)
    if k == OpKind.REGISTER:
        return reg_bits(insn.op_register(idx))
    if k == OpKind.MEMORY:
        return mem_bits(insn)
    if k == OpKind.IMMEDIATE8: return 8
    if k == OpKind.IMMEDIATE16: return 16
    if k in (OpKind.IMMEDIATE32, OpKind.IMMEDIATE8TO32): return 32
    if k == OpKind.IMMEDIATE8TO16: return 16
    return 32

def read_reg(r):
    if r in REG32_MAP: return REG32_MAP[r]
    if r in REG16_READ: return REG16_READ[r]
    if r in REG8_READ: return REG8_READ[r]
    return "0u"

def write_reg(r, expr):
    if r in REG32_MAP: return f"{REG32_MAP[r]} = (uint32_t)({expr});"
    if r in REG16_WRITE: return f"{REG16_WRITE[r]}(cpu, (uint16_t)({expr}));"
    if r in REG8_WRITE: return f"{REG8_WRITE[r]}(cpu, (uint8_t)({expr}));"
    return f"/* unsupported reg write {r} */"

def mem_ea(insn):
    parts = []
    if insn.segment_prefix == Register.FS:
        parts.append("cpu->fs_base")
    b = insn.memory_base
    if b != Register.NONE:
        parts.append(read_reg(b))
    idx = insn.memory_index
    if idx != Register.NONE:
        sc = insn.memory_index_scale
        if sc == 1:
            parts.append(read_reg(idx))
        else:
            parts.append(f"({read_reg(idx)} * {sc}u)")
    disp = insn.memory_displacement & 0xFFFFFFFF
    if disp != 0 or not parts:
        parts.append(f"0x{disp:08x}u")
    if len(parts) == 1:
        return parts[0]
    return "(" + " + ".join(parts) + ")"

def read_imm(insn, idx, bits=32):
    k = insn.op_kind(idx)
    v = insn.immediate(idx)
    if bits == 8: return f"0x{v & 0xFF:02x}u"
    if bits == 16: return f"0x{v & 0xFFFF:04x}u"
    return f"0x{v & 0xFFFFFFFF:08x}u"

def read_op(insn, idx, bits=None, ea_var=None):
    k = insn.op_kind(idx)
    if bits is None:
        bits = op_bits(insn, idx)
    if k == OpKind.REGISTER:
        return read_reg(insn.op_register(idx))
    if k == OpKind.MEMORY:
        ea = ea_var if ea_var else mem_ea(insn)
        if bits == 8: return f"r8(mem, {ea})"
        if bits == 16: return f"r16(mem, {ea})"
        if bits == 32: return f"r32(mem, {ea})"
        if bits == 64: return f"r64(mem, {ea})"
        return f"r32(mem, {ea})"
    return read_imm(insn, idx, bits)

def write_op(insn, idx, expr, bits=None, ea_var=None):
    k = insn.op_kind(idx)
    if bits is None:
        bits = op_bits(insn, idx)
    if k == OpKind.REGISTER:
        return write_reg(insn.op_register(idx), expr)
    if k == OpKind.MEMORY:
        ea = ea_var if ea_var else mem_ea(insn)
        if bits == 8: return f"w8(mem, {ea}, (uint8_t)({expr}));"
        if bits == 16: return f"w16(mem, {ea}, (uint16_t)({expr}));"
        if bits == 32: return f"w32(mem, {ea}, (uint32_t)({expr}));"
        if bits == 64: return f"w64(mem, {ea}, (uint64_t)({expr}));"
    return f"/* unsupported write_op {k} */"

def cond_expr(mnem):
    if mnem in (Mnemonic.JE, Mnemonic.SETE): return "(cpu->zf)"
    if mnem in (Mnemonic.JNE, Mnemonic.SETNE): return "(!cpu->zf)"
    if mnem in (Mnemonic.JB, Mnemonic.SETB): return "(cpu->cf)"
    if mnem in (Mnemonic.JAE, Mnemonic.SETAE): return "(!cpu->cf)"
    if mnem in (Mnemonic.JBE, Mnemonic.SETBE): return "(cpu->cf || cpu->zf)"
    if mnem in (Mnemonic.JA, Mnemonic.SETA): return "(!cpu->cf && !cpu->zf)"
    if mnem in (Mnemonic.JS, Mnemonic.SETS): return "(cpu->sf)"
    if mnem in (Mnemonic.JNS, Mnemonic.SETNS): return "(!cpu->sf)"
    if mnem in (Mnemonic.JO, Mnemonic.SETO): return "(cpu->of)"
    if mnem in (Mnemonic.JNO, Mnemonic.SETNO): return "(!cpu->of)"
    if mnem in (Mnemonic.JP, Mnemonic.SETP): return "(cpu->pf)"
    if mnem in (Mnemonic.JNP, Mnemonic.SETNP): return "(!cpu->pf)"
    if mnem in (Mnemonic.JL, Mnemonic.SETL): return "(cpu->sf != cpu->of)"
    if mnem in (Mnemonic.JGE, Mnemonic.SETGE): return "(cpu->sf == cpu->of)"
    if mnem in (Mnemonic.JLE, Mnemonic.SETLE): return "(cpu->zf || (cpu->sf != cpu->of))"
    if mnem in (Mnemonic.JG, Mnemonic.SETG): return "(!cpu->zf && (cpu->sf == cpu->of))"
    return "0"

def parse_pe(path, target_base):
    raw = open(path, "rb").read()
    pe = struct.unpack_from("<I", raw, 0x3C)[0]
    nsec = struct.unpack_from("<H", raw, pe + 6)[0]
    opt_sz = struct.unpack_from("<H", raw, pe + 20)[0]
    opt = pe + 24
    ep_rva = struct.unpack_from("<I", raw, opt + 16)[0]
    orig_base = struct.unpack_from("<I", raw, opt + 28)[0]
    sz_img = struct.unpack_from("<I", raw, opt + 56)[0]
    exp_rva, exp_sz = struct.unpack_from("<2I", raw, opt + 96 + 0 * 8)
    imp_rva, imp_sz = struct.unpack_from("<2I", raw, opt + 96 + 1 * 8)
    reloc_rva, reloc_sz = struct.unpack_from("<2I", raw, opt + 96 + 5 * 8)

    img = bytearray(sz_img)
    hdr_sz = struct.unpack_from("<I", raw, opt + 60)[0]
    img[:hdr_sz] = raw[:hdr_sz]

    so = opt + opt_sz
    secs = []
    for i in range(nsec):
        o = so + i * 40
        name = raw[o:o+8].rstrip(b"\x00").decode("ascii", "replace")
        vsz, va, rsz, rptr = struct.unpack_from("<4I", raw, o + 8)
        ch = struct.unpack_from("<I", raw, o + 36)[0]
        copy_sz = min(rsz, sz_img - va)
        if copy_sz > 0:
            img[va:va+copy_sz] = raw[rptr:rptr+copy_sz]
        secs.append((name, va, vsz, rsz, ch))

    # Apply relocations from orig_base -> target_base
    delta = (target_base - orig_base) & 0xFFFFFFFF
    relocs = {} # site_va -> relocated target_va
    if reloc_rva and reloc_sz:
        off = reloc_rva
        end = reloc_rva + reloc_sz
        while off + 8 <= end:
            page_rva, blk_sz = struct.unpack_from("<2I", img, off)
            if blk_sz == 0:
                break
            cnt = (blk_sz - 8) // 2
            for j in range(cnt):
                e = struct.unpack_from("<H", img, off + 8 + j * 2)[0]
                if (e >> 12) == 3:
                    r = page_rva + (e & 0xFFF)
                    if r + 4 <= sz_img:
                        val = struct.unpack_from("<I", img, r)[0]
                        nval = (val + delta) & 0xFFFFFFFF
                        struct.pack_into("<I", img, r, nval)
                        relocs[target_base + r] = nval
            off += blk_sz

    # Exports
    exports = {} # name -> va
    export_vas = set()
    if exp_rva and exp_sz:
        nfuncs, nnames = struct.unpack_from("<2I", img, exp_rva + 20)
        af_rva, an_rva, ao_rva = struct.unpack_from("<3I", img, exp_rva + 28)
        for i in range(nfuncs):
            frva = struct.unpack_from("<I", img, af_rva + i * 4)[0]
            if frva:
                export_vas.add(target_base + frva)
        for i in range(nnames):
            nrva = struct.unpack_from("<I", img, an_rva + i * 4)[0]
            ord_idx = struct.unpack_from("<H", img, ao_rva + i * 2)[0]
            frva = struct.unpack_from("<I", img, af_rva + ord_idx * 4)[0]
            end_s = img.index(0, nrva)
            name = bytes(img[nrva:end_s]).decode("latin1")
            if frva:
                exports[name] = target_base + frva

    # Find setjmp imports (IAT VAs) and exports so their return sites become valid dispatch targets for longjmp!
    setjmp_iats = set()
    if imp_rva and imp_sz:
        desc = imp_rva
        while desc + 20 <= sz_img:
            ilt, ts, fc, nrva, iat = struct.unpack_from("<5I", img, desc)
            if nrva == 0:
                break
            lrva = ilt or iat
            idx = 0
            while lrva + idx * 4 + 4 <= sz_img:
                val = struct.unpack_from("<I", img, lrva + idx * 4)[0]
                if val == 0:
                    break
                if not (val & 0x80000000):
                    end_s = img.index(0, val + 2)
                    fname = bytes(img[val + 2:end_s]).decode("latin1")
                    if "setjmp" in fname.lower():
                        setjmp_iats.add(target_base + iat + idx * 4)
                idx += 1
            desc += 20

    setjmp_vas = {va for name, va in exports.items() if "setjmp" in name.lower()}

    code_sec = secs[0]
    code_start = target_base + code_sec[1]
    code_end = code_start + code_sec[3]
    return {
        "img": bytes(img),
        "target_base": target_base,
        "sz_img": sz_img,
        "ep": target_base + ep_rva,
        "code_va": code_sec[1],
        "code_start": code_start,
        "code_end": code_end,
        "relocs": relocs,
        "exports": exports,
        "export_vas": export_vas,
        "setjmp_iats": setjmp_iats,
        "setjmp_vas": setjmp_vas,
    }


def disassemble_dll(pe):
    img = pe["img"]
    base = pe["target_base"]
    code_start = pe["code_start"]
    code_end = pe["code_end"]
    relocs = pe["relocs"]

    def decode_one(va):
        off = va - base
        dec = Decoder(32, img[off:off+15], ip=va)
        return dec.decode()

    def looks_like_valid_block(start_va):
        """Check whether decoding linearly from start_va reaches a branch/ret without invalid/privileged ops."""
        cur = start_va
        for _ in range(128):
            if not (code_start <= cur < code_end):
                return False
            insn = decode_one(cur)
            if insn.is_invalid or insn.mnemonic in PRIV_OR_INVALID:
                return False
            # Reject obviously bogus far/fs-indexed string decodes
            if insn.segment_prefix == Register.FS:
                if not (insn.memory_base == Register.NONE and insn.memory_index == Register.NONE and insn.memory_displacement in (0, 4, 0x18)):
                    return False
            fc = insn.flow_control
            if fc in (FlowControl.RETURN, FlowControl.UNCONDITIONAL_BRANCH, FlowControl.INDIRECT_BRANCH):
                return True
            if fc == FlowControl.EXCEPTION:
                return False
            cur = insn.next_ip
        return True

    # Phase 1: Discover all reachable instructions, direct call targets, and jump tables.
    func_entries = set()
    func_entries.add(pe["ep"])
    for va in pe["export_vas"]:
        if code_start <= va < code_end:
            func_entries.add(va)

    # DATA relocs pointing into CODE (vtables, callback tables, Borland init/exit tables)
    for site, tgt in relocs.items():
        if not (code_start <= site < code_end) and (code_start <= tgt < code_end):
            if tgt not in relocs and looks_like_valid_block(tgt):
                func_entries.add(tgt)

    visited = {}      # va -> Instruction
    jump_tables = {}  # jmp_va -> [target_va, ...]
    table_sites = set()
    work = list(func_entries)

    while work:
        addr = work.pop()
        if addr in visited or not (code_start <= addr < code_end):
            continue
        cur = addr
        while code_start <= cur < code_end and cur not in visited:
            insn = decode_one(cur)
            if insn.is_invalid:
                break
            visited[cur] = insn

            # Check for relocs inside this instruction referencing CODE (callbacks / fn ptrs)
            for bva in range(insn.ip, insn.next_ip):
                if bva in relocs:
                    tgt = relocs[bva]
                    if code_start <= tgt < code_end and tgt not in relocs and tgt not in table_sites:
                        if insn.flow_control != FlowControl.INDIRECT_BRANCH and looks_like_valid_block(tgt):
                            if tgt not in func_entries:
                                func_entries.add(tgt)
                                work.append(tgt)

            fc = insn.flow_control
            if fc == FlowControl.UNCONDITIONAL_BRANCH:
                t = insn.near_branch_target
                if code_start <= t < code_end:
                    work.append(t)
                break
            elif fc == FlowControl.INDIRECT_BRANCH:
                if (insn.op0_kind == OpKind.MEMORY and
                        insn.memory_index != Register.NONE and
                        insn.memory_index_scale == 4):
                    tbl = insn.memory_displacement & 0xFFFFFFFF
                    tgts = []
                    while tbl in relocs:
                        table_sites.add(tbl)
                        t = relocs[tbl]
                        if code_start <= t < code_end:
                            tgts.append(t)
                            work.append(t)
                        tbl += 4
                    if tgts:
                        jump_tables[cur] = tgts
                break
            elif fc == FlowControl.CONDITIONAL_BRANCH:
                t = insn.near_branch_target
                if code_start <= t < code_end:
                    work.append(t)
                cur = insn.next_ip
            elif fc == FlowControl.CALL:
                t = insn.near_branch_target
                if code_start <= t < code_end and t != insn.next_ip:
                    if t not in func_entries:
                        func_entries.add(t)
                        work.append(t)
                cur = insn.next_ip
            elif fc in (FlowControl.RETURN, FlowControl.EXCEPTION):
                break
            else:
                cur = insn.next_ip

    # Remove any accidental func_entries that landed inside jump table data or failed decode
    func_entries = {f for f in func_entries if f in visited and f not in table_sites}

    # Find all setjmp thunks (jmp dword ptr [iat]) and register every post-setjmp return site as a secondary entry!
    setjmp_stubs = set(pe["setjmp_vas"])
    setjmp_iats = pe["setjmp_iats"]
    for va, insn in visited.items():
        if (insn.flow_control == FlowControl.INDIRECT_BRANCH and
                insn.op0_kind == OpKind.MEMORY and
                insn.memory_base == Register.NONE and
                insn.memory_index == Register.NONE and
                (insn.memory_displacement & 0xFFFFFFFF) in setjmp_iats):
            setjmp_stubs.add(va)

    setjmp_ret_entries = set()
    for va, insn in visited.items():
        if insn.flow_control == FlowControl.CALL:
            if insn.near_branch_target in setjmp_stubs and insn.next_ip in visited:
                setjmp_ret_entries.add(insn.next_ip)
        elif insn.flow_control == FlowControl.INDIRECT_CALL:
            if (insn.op0_kind == OpKind.MEMORY and
                    insn.memory_base == Register.NONE and
                    insn.memory_index == Register.NONE and
                    (insn.memory_displacement & 0xFFFFFFFF) in setjmp_iats and
                    insn.next_ip in visited):
                setjmp_ret_entries.add(insn.next_ip)

    # Phase 2: Partition blocks per function (NO duplication for setjmp return sites!).
    # Each function owns all blocks reachable from its entry via fallthrough, Jcc, JMP,
    # and switch jump tables, stopping at tail-calls to other func_entries.
    funcs = {}  # entry_va -> dict(va -> insn)
    for f in sorted(func_entries):
        f_insns = {}
        f_work = [f]
        while f_work:
            addr = f_work.pop()
            if addr in f_insns or addr not in visited:
                continue
            cur = addr
            while cur in visited and cur not in f_insns:
                insn = visited[cur]
                f_insns[cur] = insn
                fc = insn.flow_control
                if fc == FlowControl.UNCONDITIONAL_BRANCH:
                    t = insn.near_branch_target
                    if t in visited and (t == f or t not in func_entries):
                        f_work.append(t)
                    break
                elif fc == FlowControl.INDIRECT_BRANCH:
                    if cur in jump_tables:
                        for t in jump_tables[cur]:
                            if t in visited and (t == f or t not in func_entries):
                                f_work.append(t)
                    break
                elif fc == FlowControl.CONDITIONAL_BRANCH:
                    t = insn.near_branch_target
                    if t in visited and (t == f or t not in func_entries):
                        f_work.append(t)
                    cur = insn.next_ip
                    if cur in func_entries and cur != f:
                        break
                elif fc in (FlowControl.RETURN, FlowControl.EXCEPTION):
                    break
                else:
                    cur = insn.next_ip
                    if cur in func_entries and cur != f:
                        break
        funcs[f] = f_insns

    # Map each setjmp_ret_entry to the owning function (so we emit a tiny trampoline instead of duplicating the body!)
    owner_of_ret = {}
    func_extra_entries = collections.defaultdict(list)
    for r in sorted(setjmp_ret_entries):
        if r in func_entries:
            continue
        owner = None
        for f, f_insns in funcs.items():
            if r in f_insns:
                owner = f
                break
        if owner is not None:
            owner_of_ret[r] = owner
            func_extra_entries[owner].append(r)

    return funcs, func_entries, jump_tables, func_extra_entries, owner_of_ret


def emit_insn(insn, f_entry, f_insns, func_entries, jump_tables, unhandled):
    m = insn.mnemonic
    ip = insn.ip
    nip = insn.next_ip
    lines = []

    def emit_branch_to(target):
        if target in f_insns:
            return f"goto L_{target:08x};"
        elif target in func_entries:
            return f"fn_{target:08x}(cpu); return;"
        else:
            return f"cpu->eip = 0x{target:08x}u; return;"

    # NOP / WAIT
    if m in (Mnemonic.NOP, Mnemonic.WAIT, Mnemonic.FNOP):
        return lines

    # MOV
    if m == Mnemonic.MOV:
        bits = op_bits(insn, 0)
        src = read_op(insn, 1, bits)
        lines.append(write_op(insn, 0, src, bits))
        return lines

    # MOVSX / MOVZX
    if m == Mnemonic.MOVSX:
        db = op_bits(insn, 0)
        sb = op_bits(insn, 1)
        src = read_op(insn, 1, sb)
        if sb == 8:
            expr = f"(uint32_t)(int32_t)(int8_t)({src})"
        else:
            expr = f"(uint32_t)(int32_t)(int16_t)({src})"
        lines.append(write_op(insn, 0, expr, db))
        return lines

    if m == Mnemonic.MOVZX:
        db = op_bits(insn, 0)
        sb = op_bits(insn, 1)
        src = read_op(insn, 1, sb)
        lines.append(write_op(insn, 0, f"(uint32_t)({src})", db))
        return lines

    # LEA
    if m == Mnemonic.LEA:
        db = op_bits(insn, 0)
        ea = mem_ea(insn)
        lines.append(write_op(insn, 0, ea, db))
        return lines

    # PUSH / POP
    if m == Mnemonic.PUSH:
        bits = op_bits(insn, 0)
        if insn.op0_kind == OpKind.IMMEDIATE8:
            val = f"(uint32_t)(int32_t)(int8_t)0x{insn.immediate(0) & 0xFF:02x}"
            lines.append(f"push32(cpu, {val});")
        elif insn.op0_kind == OpKind.IMMEDIATE8TO32:
            val = f"0x{insn.immediate(0) & 0xFFFFFFFF:08x}u"
            lines.append(f"push32(cpu, {val});")
        elif bits == 16:
            lines.append(f"push16(cpu, {read_op(insn, 0, 16)});")
        else:
            lines.append(f"push32(cpu, {read_op(insn, 0, 32)});")
        return lines

    if m == Mnemonic.POP:
        bits = op_bits(insn, 0)
        if bits == 16:
            lines.append("{ uint16_t _v = pop16(cpu); " + write_op(insn, 0, "_v", 16) + " }")
        else:
            lines.append("{ uint32_t _v = pop32(cpu); " + write_op(insn, 0, "_v", 32) + " }")
        return lines

    if m == Mnemonic.PUSHAD:
        lines.append("{ uint32_t _sp = cpu->esp; push32(cpu, cpu->eax); push32(cpu, cpu->ecx); push32(cpu, cpu->edx); push32(cpu, cpu->ebx); push32(cpu, _sp); push32(cpu, cpu->ebp); push32(cpu, cpu->esi); push32(cpu, cpu->edi); }")
        return lines
    if m == Mnemonic.POPAD:
        lines.append("{ cpu->edi = pop32(cpu); cpu->esi = pop32(cpu); cpu->ebp = pop32(cpu); (void)pop32(cpu); cpu->ebx = pop32(cpu); cpu->edx = pop32(cpu); cpu->ecx = pop32(cpu); cpu->eax = pop32(cpu); }")
        return lines
    if m == Mnemonic.PUSHFD:
        lines.append("push32(cpu, aot_pack_eflags(cpu));")
        return lines
    if m == Mnemonic.POPFD:
        lines.append("aot_unpack_eflags(cpu, pop32(cpu));")
        return lines

    if m == Mnemonic.LEAVE:
        lines.append("cpu->esp = cpu->ebp; cpu->ebp = pop32(cpu);")
        return lines
    if m == Mnemonic.ENTER:
        alloc = insn.immediate(0) & 0xFFFF
        lines.append(f"push32(cpu, cpu->ebp); cpu->ebp = cpu->esp; cpu->esp -= {alloc}u;")
        return lines

    # XCHG
    if m == Mnemonic.XCHG:
        bits = op_bits(insn, 0)
        ty = {8: "uint8_t", 16: "uint16_t", 32: "uint32_t"}[bits]
        if insn.op0_kind == OpKind.MEMORY:
            lines.append(f"{{ uint32_t _ea = {mem_ea(insn)}; {ty} _a = {read_op(insn, 0, bits, '_ea')}; {ty} _b = {read_op(insn, 1, bits)}; {write_op(insn, 0, '_b', bits, '_ea')} {write_op(insn, 1, '_a', bits)} }}")
        elif insn.op1_kind == OpKind.MEMORY:
            lines.append(f"{{ uint32_t _ea = {mem_ea(insn)}; {ty} _a = {read_op(insn, 0, bits)}; {ty} _b = {read_op(insn, 1, bits, '_ea')}; {write_op(insn, 0, '_b', bits)} {write_op(insn, 1, '_a', bits, '_ea')} }}")
        else:
            lines.append(f"{{ {ty} _a = {read_op(insn, 0, bits)}; {ty} _b = {read_op(insn, 1, bits)}; {write_op(insn, 0, '_b', bits)} {write_op(insn, 1, '_a', bits)} }}")
        return lines

    # Binary ALU ops: ADD, ADC, SUB, SBB, CMP, AND, OR, XOR, TEST
    if m in (Mnemonic.ADD, Mnemonic.ADC, Mnemonic.SUB, Mnemonic.SBB, Mnemonic.CMP):
        bits = op_bits(insn, 0)
        fn_map = {
            Mnemonic.ADD: f"op_add{bits}",
            Mnemonic.ADC: f"op_adc{bits}",
            Mnemonic.SUB: f"op_sub{bits}",
            Mnemonic.SBB: f"op_sbb{bits}",
            Mnemonic.CMP: f"op_sub{bits}",
        }
        fn = fn_map[m]
        if insn.op0_kind == OpKind.MEMORY and m != Mnemonic.CMP:
            r0 = read_op(insn, 0, bits, "_ea")
            r1 = read_op(insn, 1, bits)
            w0 = write_op(insn, 0, f"{fn}(cpu, {r0}, {r1})", bits, "_ea")
            lines.append(f"{{ uint32_t _ea = {mem_ea(insn)}; {w0} }}")
        elif m == Mnemonic.CMP:
            lines.append(f"(void){fn}(cpu, {read_op(insn, 0, bits)}, {read_op(insn, 1, bits)});")
        else:
            lines.append(write_op(insn, 0, f"{fn}(cpu, {read_op(insn, 0, bits)}, {read_op(insn, 1, bits)})", bits))
        return lines

    if m in (Mnemonic.AND, Mnemonic.OR, Mnemonic.XOR, Mnemonic.TEST):
        bits = op_bits(insn, 0)
        op_c = {Mnemonic.AND: "&", Mnemonic.OR: "|", Mnemonic.XOR: "^", Mnemonic.TEST: "&"}[m]
        # Fast idiom: xor reg, reg
        if m == Mnemonic.XOR and insn.op0_kind == OpKind.REGISTER and insn.op1_kind == OpKind.REGISTER and insn.op0_register == insn.op1_register:
            lines.append(write_op(insn, 0, f"op_logic{bits}(cpu, 0)", bits))
            return lines
        if m == Mnemonic.TEST:
            lines.append(f"(void)op_logic{bits}(cpu, ({read_op(insn, 0, bits)}) & ({read_op(insn, 1, bits)}));")
        elif insn.op0_kind == OpKind.MEMORY:
            r0 = read_op(insn, 0, bits, "_ea")
            r1 = read_op(insn, 1, bits)
            w0 = write_op(insn, 0, f"op_logic{bits}(cpu, ({r0}) {op_c} ({r1}))", bits, "_ea")
            lines.append(f"{{ uint32_t _ea = {mem_ea(insn)}; {w0} }}")
        else:
            lines.append(write_op(insn, 0, f"op_logic{bits}(cpu, ({read_op(insn, 0, bits)}) {op_c} ({read_op(insn, 1, bits)}))", bits))
        return lines

    # Unary ALU: INC, DEC, NEG, NOT
    if m in (Mnemonic.INC, Mnemonic.DEC, Mnemonic.NEG, Mnemonic.NOT):
        bits = op_bits(insn, 0)
        if m == Mnemonic.NOT:
            if insn.op0_kind == OpKind.MEMORY:
                r0 = read_op(insn, 0, bits, "_ea")
                w0 = write_op(insn, 0, f"~({r0})", bits, "_ea")
                lines.append(f"{{ uint32_t _ea = {mem_ea(insn)}; {w0} }}")
            else:
                lines.append(write_op(insn, 0, f"~({read_op(insn, 0, bits)})", bits))
        else:
            fn = {Mnemonic.INC: f"op_inc{bits}", Mnemonic.DEC: f"op_dec{bits}", Mnemonic.NEG: f"op_neg{bits}"}[m]
            if insn.op0_kind == OpKind.MEMORY:
                r0 = read_op(insn, 0, bits, "_ea")
                w0 = write_op(insn, 0, f"{fn}(cpu, {r0})", bits, "_ea")
                lines.append(f"{{ uint32_t _ea = {mem_ea(insn)}; {w0} }}")
            else:
                lines.append(write_op(insn, 0, f"{fn}(cpu, {read_op(insn, 0, bits)})", bits))
        return lines

    # Shifts & Rotates
    if m in (Mnemonic.SHL, Mnemonic.SAL, Mnemonic.SHR, Mnemonic.SAR,
             Mnemonic.ROL, Mnemonic.ROR, Mnemonic.RCL, Mnemonic.RCR):
        bits = op_bits(insn, 0)
        base_fn = {
            Mnemonic.SHL: "op_shl", Mnemonic.SAL: "op_shl",
            Mnemonic.SHR: "op_shr", Mnemonic.SAR: "op_sar",
            Mnemonic.ROL: "op_rol", Mnemonic.ROR: "op_ror",
            Mnemonic.RCL: "op_rcl", Mnemonic.RCR: "op_rcr",
        }[m]
        fn = f"{base_fn}{bits}"
        cnt = read_op(insn, 1, 8)
        if insn.op0_kind == OpKind.MEMORY:
            r0 = read_op(insn, 0, bits, "_ea")
            w0 = write_op(insn, 0, f"{fn}(cpu, {r0}, {cnt})", bits, "_ea")
            lines.append(f"{{ uint32_t _ea = {mem_ea(insn)}; {w0} }}")
        else:
            lines.append(write_op(insn, 0, f"{fn}(cpu, {read_op(insn, 0, bits)}, {cnt})", bits))
        return lines

    if m in (Mnemonic.SHLD, Mnemonic.SHRD):
        fn = "op_shld32" if m == Mnemonic.SHLD else "op_shrd32"
        src = read_op(insn, 1, 32)
        cnt = read_op(insn, 2, 8)
        if insn.op0_kind == OpKind.MEMORY:
            r0 = read_op(insn, 0, 32, "_ea")
            w0 = write_op(insn, 0, f"{fn}(cpu, {r0}, {src}, {cnt})", 32, "_ea")
            lines.append(f"{{ uint32_t _ea = {mem_ea(insn)}; {w0} }}")
        else:
            lines.append(write_op(insn, 0, f"{fn}(cpu, {read_op(insn, 0, 32)}, {src}, {cnt})", 32))
        return lines

    # Sign extensions: CBW, CWDE, CWD, CDQ
    if m == Mnemonic.CBW:
        lines.append("set_ax(cpu, (uint16_t)(int16_t)(int8_t)cpu->eax);")
        return lines
    if m == Mnemonic.CWDE:
        lines.append("cpu->eax = (uint32_t)(int32_t)(int16_t)cpu->eax;")
        return lines
    if m == Mnemonic.CWD:
        lines.append("set_dx(cpu, ((int16_t)cpu->eax < 0) ? 0xFFFFu : 0u);")
        return lines
    if m == Mnemonic.CDQ:
        lines.append("cpu->edx = ((int32_t)cpu->eax < 0) ? 0xFFFFFFFFu : 0u;")
        return lines

    # MUL / IMUL / DIV / IDIV
    if m == Mnemonic.MUL:
        bits = op_bits(insn, 0)
        src = read_op(insn, 0, bits)
        if bits == 8:
            lines.append(f"{{ uint16_t _r = (uint16_t)(uint8_t)cpu->eax * (uint16_t)({src}); set_ax(cpu, _r); cpu->cf = cpu->of = ((_r >> 8) != 0); }}")
        elif bits == 16:
            lines.append(f"{{ uint32_t _r = (uint32_t)(uint16_t)cpu->eax * (uint32_t)({src}); set_ax(cpu, (uint16_t)_r); set_dx(cpu, (uint16_t)(_r >> 16)); cpu->cf = cpu->of = ((_r >> 16) != 0); }}")
        else:
            lines.append(f"{{ uint64_t _r = (uint64_t)cpu->eax * (uint64_t)({src}); cpu->eax = (uint32_t)_r; cpu->edx = (uint32_t)(_r >> 32); cpu->cf = cpu->of = (cpu->edx != 0); }}")
        return lines

    if m == Mnemonic.IMUL:
        oc = insn.op_count
        bits = op_bits(insn, 0)
        if oc == 1:
            src = read_op(insn, 0, bits)
            if bits == 8:
                lines.append(f"{{ int16_t _r = (int16_t)(int8_t)cpu->eax * (int16_t)(int8_t)({src}); set_ax(cpu, (uint16_t)_r); cpu->cf = cpu->of = (_r != (int16_t)(int8_t)_r); }}")
            elif bits == 16:
                lines.append(f"{{ int32_t _r = (int32_t)(int16_t)cpu->eax * (int32_t)(int16_t)({src}); set_ax(cpu, (uint16_t)_r); set_dx(cpu, (uint16_t)((uint32_t)_r >> 16)); cpu->cf = cpu->of = (_r != (int32_t)(int16_t)_r); }}")
            else:
                lines.append(f"{{ int64_t _r = (int64_t)(int32_t)cpu->eax * (int64_t)(int32_t)({src}); cpu->eax = (uint32_t)_r; cpu->edx = (uint32_t)((uint64_t)_r >> 32); cpu->cf = cpu->of = (_r != (int64_t)(int32_t)_r); }}")
        elif oc == 2:
            a = read_op(insn, 0, bits)
            b = read_op(insn, 1, bits)
            if bits == 16:
                lines.append(f"{{ int32_t _r = (int32_t)(int16_t)({a}) * (int32_t)(int16_t)({b}); {write_op(insn, 0, '(uint16_t)_r', 16)} cpu->cf = cpu->of = (_r != (int32_t)(int16_t)_r); }}")
            else:
                lines.append(f"{{ int64_t _r = (int64_t)(int32_t)({a}) * (int64_t)(int32_t)({b}); {write_op(insn, 0, '(uint32_t)_r', 32)} cpu->cf = cpu->of = (_r != (int64_t)(int32_t)_r); }}")
        else:
            a = read_op(insn, 1, bits)
            b = read_op(insn, 2, bits)
            if bits == 16:
                lines.append(f"{{ int32_t _r = (int32_t)(int16_t)({a}) * (int32_t)(int16_t)({b}); {write_op(insn, 0, '(uint16_t)_r', 16)} cpu->cf = cpu->of = (_r != (int32_t)(int16_t)_r); }}")
            else:
                lines.append(f"{{ int64_t _r = (int64_t)(int32_t)({a}) * (int64_t)(int32_t)({b}); {write_op(insn, 0, '(uint32_t)_r', 32)} cpu->cf = cpu->of = (_r != (int64_t)(int32_t)_r); }}")
        return lines

    if m == Mnemonic.DIV:
        bits = op_bits(insn, 0)
        src = read_op(insn, 0, bits)
        if bits == 8:
            lines.append(f"{{ uint8_t _d = ({src}); uint16_t _n = (uint16_t)cpu->eax; set_al(cpu, (uint8_t)(_n / _d)); set_ah(cpu, (uint8_t)(_n % _d)); }}")
        elif bits == 16:
            lines.append(f"{{ uint16_t _d = ({src}); uint32_t _n = ((uint32_t)(uint16_t)cpu->edx << 16) | (uint16_t)cpu->eax; set_ax(cpu, (uint16_t)(_n / _d)); set_dx(cpu, (uint16_t)(_n % _d)); }}")
        else:
            lines.append(f"{{ uint32_t _d = ({src}); uint64_t _n = ((uint64_t)cpu->edx << 32) | cpu->eax; cpu->eax = (uint32_t)(_n / _d); cpu->edx = (uint32_t)(_n % _d); }}")
        return lines

    if m == Mnemonic.IDIV:
        bits = op_bits(insn, 0)
        src = read_op(insn, 0, bits)
        if bits == 8:
            lines.append(f"{{ int8_t _d = (int8_t)({src}); int16_t _n = (int16_t)(uint16_t)cpu->eax; set_al(cpu, (uint8_t)(_n / _d)); set_ah(cpu, (uint8_t)(_n % _d)); }}")
        elif bits == 16:
            lines.append(f"{{ int16_t _d = (int16_t)({src}); int32_t _n = (int32_t)(((uint32_t)(uint16_t)cpu->edx << 16) | (uint16_t)cpu->eax); set_ax(cpu, (uint16_t)(_n / _d)); set_dx(cpu, (uint16_t)(_n % _d)); }}")
        else:
            lines.append(f"{{ int32_t _d = (int32_t)({src}); int64_t _n = (int64_t)(((uint64_t)cpu->edx << 32) | cpu->eax); cpu->eax = (uint32_t)(_n / _d); cpu->edx = (uint32_t)(_n % _d); }}")
        return lines

    # Flag manipulation
    if m == Mnemonic.CLC: lines.append("cpu->cf = 0;"); return lines
    if m == Mnemonic.STC: lines.append("cpu->cf = 1;"); return lines
    if m == Mnemonic.CMC: lines.append("cpu->cf ^= 1;"); return lines
    if m == Mnemonic.CLD: lines.append("cpu->df = 0;"); return lines
    if m == Mnemonic.STD: lines.append("cpu->df = 1;"); return lines
    if m == Mnemonic.SAHF:
        lines.append("{ uint8_t _ah = (uint8_t)(cpu->eax >> 8); cpu->sf = (_ah >> 7) & 1; cpu->zf = (_ah >> 6) & 1; cpu->af = (_ah >> 4) & 1; cpu->pf = (_ah >> 2) & 1; cpu->cf = _ah & 1; }")
        return lines
    if m == Mnemonic.LAHF:
        lines.append("set_ah(cpu, (uint8_t)(0x02u | ((cpu->sf & 1) << 7) | ((cpu->zf & 1) << 6) | ((cpu->af & 1) << 4) | ((cpu->pf & 1) << 2) | (cpu->cf & 1)));")
        return lines

    # SETcc
    if m in (Mnemonic.SETE, Mnemonic.SETNE, Mnemonic.SETB, Mnemonic.SETAE,
             Mnemonic.SETBE, Mnemonic.SETA, Mnemonic.SETS, Mnemonic.SETNS,
             Mnemonic.SETO, Mnemonic.SETNO, Mnemonic.SETP, Mnemonic.SETNP,
             Mnemonic.SETL, Mnemonic.SETGE, Mnemonic.SETLE, Mnemonic.SETG):
        lines.append(write_op(insn, 0, f"({cond_expr(m)} ? 1u : 0u)", 8))
        return lines

    # XLATB
    if m == Mnemonic.XLATB:
        lines.append("set_al(cpu, r8(mem, cpu->ebx + (uint8_t)cpu->eax));")
        return lines

    # String instructions
    if m in (Mnemonic.MOVSB, Mnemonic.MOVSW, Mnemonic.MOVSD):
        sz = {Mnemonic.MOVSB: 1, Mnemonic.MOVSW: 2, Mnemonic.MOVSD: 4}[m]
        rw = {1: ("r8", "w8"), 2: ("r16", "w16"), 4: ("r32", "w32")}[sz]
        if insn.has_rep_prefix:
            lines.append(f"{{ int32_t _d = cpu->df ? -{sz} : {sz}; while (cpu->ecx) {{ {rw[1]}(mem, cpu->edi, {rw[0]}(mem, cpu->esi)); cpu->esi += _d; cpu->edi += _d; cpu->ecx--; }} }}")
        else:
            lines.append(f"{{ int32_t _d = cpu->df ? -{sz} : {sz}; {rw[1]}(mem, cpu->edi, {rw[0]}(mem, cpu->esi)); cpu->esi += _d; cpu->edi += _d; }}")
        return lines

    if m in (Mnemonic.STOSB, Mnemonic.STOSW, Mnemonic.STOSD):
        sz = {Mnemonic.STOSB: 1, Mnemonic.STOSW: 2, Mnemonic.STOSD: 4}[m]
        wfn = {1: "w8", 2: "w16", 4: "w32"}[sz]
        val = {1: "(uint8_t)cpu->eax", 2: "(uint16_t)cpu->eax", 4: "cpu->eax"}[sz]
        if insn.has_rep_prefix:
            lines.append(f"{{ int32_t _d = cpu->df ? -{sz} : {sz}; while (cpu->ecx) {{ {wfn}(mem, cpu->edi, {val}); cpu->edi += _d; cpu->ecx--; }} }}")
        else:
            lines.append(f"{{ int32_t _d = cpu->df ? -{sz} : {sz}; {wfn}(mem, cpu->edi, {val}); cpu->edi += _d; }}")
        return lines

    if m in (Mnemonic.LODSB, Mnemonic.LODSW, Mnemonic.LODSD):
        sz = {Mnemonic.LODSB: 1, Mnemonic.LODSW: 2, Mnemonic.LODSD: 4}[m]
        body = {
            1: "set_al(cpu, r8(mem, cpu->esi));",
            2: "set_ax(cpu, r16(mem, cpu->esi));",
            4: "cpu->eax = r32(mem, cpu->esi);",
        }[sz]
        if insn.has_rep_prefix:
            lines.append(f"{{ int32_t _d = cpu->df ? -{sz} : {sz}; while (cpu->ecx) {{ {body} cpu->esi += _d; cpu->ecx--; }} }}")
        else:
            lines.append(f"{{ int32_t _d = cpu->df ? -{sz} : {sz}; {body} cpu->esi += _d; }}")
        return lines

    if m in (Mnemonic.SCASB, Mnemonic.SCASW, Mnemonic.SCASD):
        sz = {Mnemonic.SCASB: 1, Mnemonic.SCASW: 2, Mnemonic.SCASD: 4}[m]
        bits = sz * 8
        rfn = {1: "r8", 2: "r16", 4: "r32"}[sz]
        aval = {1: "(uint8_t)cpu->eax", 2: "(uint16_t)cpu->eax", 4: "cpu->eax"}[sz]
        if insn.has_rep_prefix:
            lines.append(f"{{ int32_t _d = cpu->df ? -{sz} : {sz}; while (cpu->ecx) {{ (void)op_sub{bits}(cpu, {aval}, {rfn}(mem, cpu->edi)); cpu->edi += _d; cpu->ecx--; if (!cpu->zf) break; }} }}")
        elif insn.has_repne_prefix:
            lines.append(f"{{ int32_t _d = cpu->df ? -{sz} : {sz}; while (cpu->ecx) {{ (void)op_sub{bits}(cpu, {aval}, {rfn}(mem, cpu->edi)); cpu->edi += _d; cpu->ecx--; if (cpu->zf) break; }} }}")
        else:
            lines.append(f"{{ int32_t _d = cpu->df ? -{sz} : {sz}; (void)op_sub{bits}(cpu, {aval}, {rfn}(mem, cpu->edi)); cpu->edi += _d; }}")
        return lines

    if m in (Mnemonic.CMPSB, Mnemonic.CMPSW, Mnemonic.CMPSD):
        sz = {Mnemonic.CMPSB: 1, Mnemonic.CMPSW: 2, Mnemonic.CMPSD: 4}[m]
        bits = sz * 8
        rfn = {1: "r8", 2: "r16", 4: "r32"}[sz]
        if insn.has_rep_prefix:
            lines.append(f"{{ int32_t _d = cpu->df ? -{sz} : {sz}; while (cpu->ecx) {{ (void)op_sub{bits}(cpu, {rfn}(mem, cpu->esi), {rfn}(mem, cpu->edi)); cpu->esi += _d; cpu->edi += _d; cpu->ecx--; if (!cpu->zf) break; }} }}")
        elif insn.has_repne_prefix:
            lines.append(f"{{ int32_t _d = cpu->df ? -{sz} : {sz}; while (cpu->ecx) {{ (void)op_sub{bits}(cpu, {rfn}(mem, cpu->esi), {rfn}(mem, cpu->edi)); cpu->esi += _d; cpu->edi += _d; cpu->ecx--; if (cpu->zf) break; }} }}")
        else:
            lines.append(f"{{ int32_t _d = cpu->df ? -{sz} : {sz}; (void)op_sub{bits}(cpu, {rfn}(mem, cpu->esi), {rfn}(mem, cpu->edi)); cpu->esi += _d; cpu->edi += _d; }}")
        return lines

    # Control flow: Jcc, JECXZ, JCXZ, LOOP, LOOPE, LOOPNE
    if m in (Mnemonic.JE, Mnemonic.JNE, Mnemonic.JB, Mnemonic.JAE,
             Mnemonic.JBE, Mnemonic.JA, Mnemonic.JS, Mnemonic.JNS,
             Mnemonic.JO, Mnemonic.JNO, Mnemonic.JP, Mnemonic.JNP,
             Mnemonic.JL, Mnemonic.JGE, Mnemonic.JLE, Mnemonic.JG):
        t = insn.near_branch_target
        lines.append(f"if ({cond_expr(m)}) {{ {emit_branch_to(t)} }}")
        return lines

    if m == Mnemonic.JECXZ:
        lines.append(f"if (cpu->ecx == 0) {{ {emit_branch_to(insn.near_branch_target)} }}")
        return lines
    if m == Mnemonic.JCXZ:
        lines.append(f"if ((uint16_t)cpu->ecx == 0) {{ {emit_branch_to(insn.near_branch_target)} }}")
        return lines
    if m == Mnemonic.LOOP:
        lines.append(f"if (--cpu->ecx != 0) {{ {emit_branch_to(insn.near_branch_target)} }}")
        return lines
    if m == Mnemonic.LOOPE:
        lines.append(f"if (--cpu->ecx != 0 && cpu->zf) {{ {emit_branch_to(insn.near_branch_target)} }}")
        return lines
    if m == Mnemonic.LOOPNE:
        lines.append(f"if (--cpu->ecx != 0 && !cpu->zf) {{ {emit_branch_to(insn.near_branch_target)} }}")
        return lines

    # JMP
    if m == Mnemonic.JMP:
        if insn.flow_control == FlowControl.UNCONDITIONAL_BRANCH:
            lines.append(emit_branch_to(insn.near_branch_target))
        else:
            tgt_expr = read_op(insn, 0, 32)
            if ip in jump_tables:
                lines.append(f"{{ uint32_t _t = {tgt_expr}; switch (_t) {{")
                for t in sorted(set(jump_tables[ip])):
                    lines.append(f"  case 0x{t:08x}u: {emit_branch_to(t)}")
                lines.append("  default: cpu->eip = _t; return; } }")
            else:
                lines.append(f"{{ uint32_t _t = {tgt_expr}; aot_dispatch(cpu, _t); return; }}")
        return lines

    # CALL
    if m == Mnemonic.CALL:
        if insn.flow_control == FlowControl.CALL:
            t = insn.near_branch_target
            if t == nip:
                lines.append(f"push32(cpu, 0x{nip:08x}u);")
            elif t in func_entries:
                lines.append(f"{{ uint32_t _sp0 = cpu->esp; push32(cpu, 0x{nip:08x}u); fn_{t:08x}(cpu); if (aot_post_call(cpu, 0x{nip:08x}u, _sp0)) return; }}")
            else:
                lines.append(f"{{ uint32_t _sp0 = cpu->esp; push32(cpu, 0x{nip:08x}u); aot_dispatch(cpu, 0x{t:08x}u); if (aot_post_call(cpu, 0x{nip:08x}u, _sp0)) return; }}")
        else:
            tgt_expr = read_op(insn, 0, 32)
            lines.append(f"{{ uint32_t _t = {tgt_expr}; uint32_t _sp0 = cpu->esp; push32(cpu, 0x{nip:08x}u); aot_dispatch(cpu, _t); if (aot_post_call(cpu, 0x{nip:08x}u, _sp0)) return; }}")
        return lines

    # RET
    if m == Mnemonic.RET:
        if insn.op_count == 1:
            imm = insn.immediate(0) & 0xFFFF
            lines.append(f"cpu->eip = pop32(cpu); cpu->esp += {imm}u; return;")
        else:
            lines.append("cpu->eip = pop32(cpu); return;")
        return lines

    # =========================================================================
    # x87 FPU Instructions
    # =========================================================================
    def fpu_read_mem(insn):
        ea = mem_ea(insn)
        b = mem_bits(insn)
        if b == 32: return f"(double)rf32(mem, {ea})"
        if b == 64: return f"rf64(mem, {ea})"
        if b == 80: return f"rf80(mem, {ea})"
        return f"rf64(mem, {ea})"

    def fpu_read_int(insn):
        ea = mem_ea(insn)
        b = mem_bits(insn)
        if b == 16: return f"(double)(int16_t)r16(mem, {ea})"
        if b == 32: return f"(double)(int32_t)r32(mem, {ea})"
        return f"(double)(int64_t)r64(mem, {ea})"

    if m == Mnemonic.FLD:
        if insn.op0_kind == OpKind.REGISTER:
            idx = ST_REGS[insn.op0_register]
            lines.append(f"fpu_push(cpu, *fpu_stp(cpu, {idx}));")
        else:
            lines.append(f"fpu_push(cpu, {fpu_read_mem(insn)});")
        return lines
    if m == Mnemonic.FILD:
        lines.append(f"fpu_push(cpu, {fpu_read_int(insn)});")
        return lines
    if m == Mnemonic.FLDZ: lines.append("fpu_push(cpu, 0.0);"); return lines
    if m == Mnemonic.FLD1: lines.append("fpu_push(cpu, 1.0);"); return lines
    if m == Mnemonic.FLDPI: lines.append("fpu_push(cpu, 3.14159265358979323846);"); return lines
    if m == Mnemonic.FLDL2E: lines.append("fpu_push(cpu, 1.44269504088896340736);"); return lines
    if m == Mnemonic.FLDL2T: lines.append("fpu_push(cpu, 3.32192809488736234787);"); return lines
    if m == Mnemonic.FLDLG2: lines.append("fpu_push(cpu, 0.30102999566398119521);"); return lines
    if m == Mnemonic.FLDLN2: lines.append("fpu_push(cpu, 0.69314718055994530942);"); return lines

    if m in (Mnemonic.FST, Mnemonic.FSTP):
        pop_s = " (void)fpu_pop(cpu);" if m == Mnemonic.FSTP else ""
        if insn.op0_kind == OpKind.REGISTER:
            idx = ST_REGS[insn.op0_register]
            lines.append(f"{{ double _v = *fpu_stp(cpu, 0); *fpu_stp(cpu, {idx}) = _v;{pop_s} }}")
        else:
            ea = mem_ea(insn)
            b = mem_bits(insn)
            if b == 32:
                lines.append(f"wf32(mem, {ea}, (float)*fpu_stp(cpu, 0));{pop_s}")
            elif b == 64:
                lines.append(f"wf64(mem, {ea}, *fpu_stp(cpu, 0));{pop_s}")
            else:
                lines.append(f"wf80(mem, {ea}, *fpu_stp(cpu, 0));{pop_s}")
        return lines

    if m in (Mnemonic.FIST, Mnemonic.FISTP, Mnemonic.FISTTP):
        ea = mem_ea(insn)
        b = mem_bits(insn)
        pop_s = " (void)fpu_pop(cpu);" if m != Mnemonic.FIST else ""
        rfn = "(int64_t)(*fpu_stp(cpu, 0))" if m == Mnemonic.FISTTP else "fpu_round_i64(cpu, *fpu_stp(cpu, 0))"
        if b == 16:
            lines.append(f"w16(mem, {ea}, (uint16_t)(int16_t){rfn});{pop_s}")
        elif b == 32:
            lines.append(f"w32(mem, {ea}, (uint32_t)(int32_t){rfn});{pop_s}")
        else:
            lines.append(f"w64(mem, {ea}, (uint64_t){rfn});{pop_s}")
        return lines

    # FPU binary arithmetic
    fpu_bin = {
        Mnemonic.FADD: ("+", False, False), Mnemonic.FADDP: ("+", True, False),
        Mnemonic.FMUL: ("*", False, False), Mnemonic.FMULP: ("*", True, False),
        Mnemonic.FSUB: ("-", False, False), Mnemonic.FSUBP: ("-", True, False),
        Mnemonic.FSUBR: ("-", False, True), Mnemonic.FSUBRP: ("-", True, True),
        Mnemonic.FDIV: ("/", False, False), Mnemonic.FDIVP: ("/", True, False),
        Mnemonic.FDIVR: ("/", False, True), Mnemonic.FDIVRP: ("/", True, True),
    }
    if m in fpu_bin:
        op_c, do_pop, rev = fpu_bin[m]
        pop_s = " (void)fpu_pop(cpu);" if do_pop else ""
        if insn.op_count == 1 and insn.op0_kind == OpKind.MEMORY:
            rhs = fpu_read_mem(insn)
            if rev:
                lines.append(f"*fpu_stp(cpu, 0) = ({rhs}) {op_c} (*fpu_stp(cpu, 0));")
            else:
                lines.append(f"*fpu_stp(cpu, 0) = (*fpu_stp(cpu, 0)) {op_c} ({rhs});")
        else:
            i0 = ST_REGS[insn.op0_register] if insn.op_count >= 1 else 1
            i1 = ST_REGS[insn.op1_register] if insn.op_count >= 2 else 0
            if rev:
                lines.append(f"{{ double _a = *fpu_stp(cpu, {i0}), _b = *fpu_stp(cpu, {i1}); *fpu_stp(cpu, {i0}) = _b {op_c} _a;{pop_s} }}")
            else:
                lines.append(f"{{ double _a = *fpu_stp(cpu, {i0}), _b = *fpu_stp(cpu, {i1}); *fpu_stp(cpu, {i0}) = _a {op_c} _b;{pop_s} }}")
        return lines

    fpu_int_bin = {
        Mnemonic.FIADD: ("+", False), Mnemonic.FIMUL: ("*", False),
        Mnemonic.FISUB: ("-", False), Mnemonic.FISUBR: ("-", True),
        Mnemonic.FIDIV: ("/", False), Mnemonic.FIDIVR: ("/", True),
    }
    if m in fpu_int_bin:
        op_c, rev = fpu_int_bin[m]
        rhs = fpu_read_int(insn)
        if rev:
            lines.append(f"*fpu_stp(cpu, 0) = ({rhs}) {op_c} (*fpu_stp(cpu, 0));")
        else:
            lines.append(f"*fpu_stp(cpu, 0) = (*fpu_stp(cpu, 0)) {op_c} ({rhs});")
        return lines

    # FPU compares
    if m in (Mnemonic.FCOM, Mnemonic.FCOMP, Mnemonic.FUCOM, Mnemonic.FUCOMP):
        do_pop = m in (Mnemonic.FCOMP, Mnemonic.FUCOMP)
        pop_s = " (void)fpu_pop(cpu);" if do_pop else ""
        if insn.op_count == 0:
            lines.append(f"fpu_cmp(cpu, *fpu_stp(cpu, 0), *fpu_stp(cpu, 1));{pop_s}")
        elif insn.op_count == 2 and insn.op1_kind == OpKind.REGISTER:
            idx = ST_REGS[insn.op1_register]
            lines.append(f"fpu_cmp(cpu, *fpu_stp(cpu, 0), *fpu_stp(cpu, {idx}));{pop_s}")
        elif insn.op0_kind == OpKind.REGISTER:
            idx = ST_REGS[insn.op0_register]
            lines.append(f"fpu_cmp(cpu, *fpu_stp(cpu, 0), *fpu_stp(cpu, {idx}));{pop_s}")
        else:
            lines.append(f"fpu_cmp(cpu, *fpu_stp(cpu, 0), {fpu_read_mem(insn)});{pop_s}")
        return lines
    if m in (Mnemonic.FCOMPP, Mnemonic.FUCOMPP):
        lines.append("fpu_cmp(cpu, *fpu_stp(cpu, 0), *fpu_stp(cpu, 1)); (void)fpu_pop(cpu); (void)fpu_pop(cpu);")
        return lines
    if m == Mnemonic.FTST:
        lines.append("fpu_cmp(cpu, *fpu_stp(cpu, 0), 0.0);")
        return lines
    if m == Mnemonic.FXAM:
        lines.append("fpu_fxam(cpu);")
        return lines
    if m in (Mnemonic.FCOMI, Mnemonic.FCOMIP, Mnemonic.FUCOMI, Mnemonic.FUCOMIP):
        idx = ST_REGS[insn.op1_register] if insn.op_count >= 2 else 1
        pop_s = " (void)fpu_pop(cpu);" if m in (Mnemonic.FCOMIP, Mnemonic.FUCOMIP) else ""
        lines.append(f"{{ double _a = *fpu_stp(cpu, 0), _b = *fpu_stp(cpu, {idx}); if (isnan(_a) || isnan(_b)) {{ cpu->zf = cpu->pf = cpu->cf = 1; }} else if (_a < _b) {{ cpu->zf = cpu->pf = 0; cpu->cf = 1; }} else if (_a > _b) {{ cpu->zf = cpu->pf = cpu->cf = 0; }} else {{ cpu->zf = 1; cpu->pf = cpu->cf = 0; }}{pop_s} }}")
        return lines

    # FPU unary & transcendentals & control
    if m == Mnemonic.FCHS: lines.append("*fpu_stp(cpu, 0) = -(*fpu_stp(cpu, 0));"); return lines
    if m == Mnemonic.FABS: lines.append("*fpu_stp(cpu, 0) = fabs(*fpu_stp(cpu, 0));"); return lines
    if m == Mnemonic.FSQRT: lines.append("*fpu_stp(cpu, 0) = sqrt(*fpu_stp(cpu, 0));"); return lines
    if m == Mnemonic.FSIN: lines.append("*fpu_stp(cpu, 0) = sin(*fpu_stp(cpu, 0));"); return lines
    if m == Mnemonic.FCOS: lines.append("*fpu_stp(cpu, 0) = cos(*fpu_stp(cpu, 0));"); return lines
    if m == Mnemonic.FSINCOS:
        lines.append("{ double _x = *fpu_stp(cpu, 0); *fpu_stp(cpu, 0) = sin(_x); fpu_push(cpu, cos(_x)); }")
        return lines
    if m == Mnemonic.FPTAN:
        lines.append("*fpu_stp(cpu, 0) = tan(*fpu_stp(cpu, 0)); fpu_push(cpu, 1.0); cpu->fpu_sw &= (uint16_t)~0x0400u;")
        return lines
    if m == Mnemonic.FPATAN:
        lines.append("{ double _x = fpu_pop(cpu); *fpu_stp(cpu, 0) = atan2(*fpu_stp(cpu, 0), _x); }")
        return lines
    if m == Mnemonic.F2XM1:
        lines.append("*fpu_stp(cpu, 0) = exp2(*fpu_stp(cpu, 0)) - 1.0;")
        return lines
    if m == Mnemonic.FYL2X:
        lines.append("{ double _x = fpu_pop(cpu); *fpu_stp(cpu, 0) = (*fpu_stp(cpu, 0)) * log2(_x); }")
        return lines
    if m == Mnemonic.FYL2XP1:
        lines.append("{ double _x = fpu_pop(cpu); *fpu_stp(cpu, 0) = (*fpu_stp(cpu, 0)) * log2(_x + 1.0); }")
        return lines
    if m == Mnemonic.FSCALE:
        lines.append("*fpu_stp(cpu, 0) = ldexp(*fpu_stp(cpu, 0), (int)trunc(*fpu_stp(cpu, 1)));")
        return lines
    if m == Mnemonic.FRNDINT:
        lines.append("*fpu_stp(cpu, 0) = fpu_round_double(cpu, *fpu_stp(cpu, 0));")
        return lines
    if m in (Mnemonic.FPREM, Mnemonic.FPREM1):
        lines.append("fpu_fprem(cpu);")
        return lines
    if m == Mnemonic.FXTRACT:
        lines.append("fpu_fxtract(cpu);")
        return lines
    if m == Mnemonic.FXCH:
        if insn.op_count >= 2 and insn.op1_kind == OpKind.REGISTER:
            idx = ST_REGS[insn.op1_register]
        elif insn.op_count == 1 and insn.op0_kind == OpKind.REGISTER:
            idx = ST_REGS[insn.op0_register]
        else:
            idx = 1
        lines.append(f"{{ double _t = *fpu_stp(cpu, 0); *fpu_stp(cpu, 0) = *fpu_stp(cpu, {idx}); *fpu_stp(cpu, {idx}) = _t; }}")
        return lines
    if m == Mnemonic.FFREE:
        return lines
    if m == Mnemonic.FNINIT:
        lines.append("fpu_init(cpu);")
        return lines
    if m == Mnemonic.FNCLEX:
        lines.append("cpu->fpu_sw &= (uint16_t)~0x80FFu;")
        return lines
    if m == Mnemonic.FLDCW:
        lines.append(f"cpu->fpu_cw = r16(mem, {mem_ea(insn)});")
        return lines
    if m == Mnemonic.FNSTCW:
        lines.append(f"w16(mem, {mem_ea(insn)}, cpu->fpu_cw);")
        return lines
    if m == Mnemonic.FNSTSW:
        if insn.op0_kind == OpKind.REGISTER:
            lines.append("set_ax(cpu, fpu_get_sw(cpu));")
        else:
            lines.append(f"w16(mem, {mem_ea(insn)}, fpu_get_sw(cpu));")
        return lines
    if m == Mnemonic.FNSTENV:
        ea = mem_ea(insn)
        lines.append(f"{{ uint32_t _e = {ea}; w32(mem, _e + 0, cpu->fpu_cw); w32(mem, _e + 4, fpu_get_sw(cpu)); w32(mem, _e + 8, 0xFFFFu); }}")
        return lines
    if m == Mnemonic.FLDENV:
        ea = mem_ea(insn)
        lines.append(f"{{ uint32_t _e = {ea}; cpu->fpu_cw = r16(mem, _e + 0); cpu->fpu_sw = r16(mem, _e + 4); }}")
        return lines

    # INT / INT3
    if m in (Mnemonic.INT, Mnemonic.INT3):
        lines.append(f"aot_trap(cpu, 0x{ip:08x}u, \"{str(insn)}\"); return;")
        return lines

    # Fallback for any rare / dead misdecoded opcode
    unhandled[m] += 1
    lines.append(f"aot_trap(cpu, 0x{ip:08x}u, \"unhandled: {str(insn)}\"); return;")
    return lines


def generate_c(dll_path, mod_name, target_base, out_dir, funcs_per_file=300):
    os.makedirs(out_dir, exist_ok=True)
    pe = parse_pe(dll_path, target_base)
    funcs, func_entries, jump_tables, func_extra_entries, owner_of_ret = disassemble_dll(pe)

    # Write header declaring all lifted functions for this module
    decl_path = os.path.join(out_dir, f"{mod_name}_decl.h")
    sorted_entries = sorted(funcs.keys())
    all_dispatch_entries = sorted(set(sorted_entries) | set(owner_of_ret.keys()))
    with open(decl_path, "w", encoding="utf-8") as hf:
        hf.write("#pragma once\n#include \"aot_cpu.h\"\n")
        hf.write("#ifdef __cplusplus\nextern \"C\" {\n#endif\n")
        for f in all_dispatch_entries:
            hf.write(f"AOT_HIDDEN void fn_{f:08x}(AotCpu* __restrict cpu);\n")
        hf.write(f"extern const AotFuncEntry k_{mod_name}_funcs[];\n")
        hf.write(f"extern const uint32_t k_{mod_name}_func_count;\n")
        hf.write(f"extern const uint32_t k_{mod_name}_base;\n")
        hf.write(f"extern const uint32_t k_{mod_name}_end;\n")
        hf.write("#ifdef __cplusplus\n}\n#endif\n")

    # Emit chunked .c files
    unhandled = collections.Counter()
    c_files = []
    total_insns = 0
    for chunk_idx in range(0, len(sorted_entries), funcs_per_file):
        batch = sorted_entries[chunk_idx:chunk_idx + funcs_per_file]
        cname = f"{mod_name}_part{chunk_idx // funcs_per_file:02d}.c"
        cpath = os.path.join(out_dir, cname)
        c_files.append(cname)
        with open(cpath, "w", encoding="utf-8") as cf:
            cf.write(f"#include \"{mod_name}_decl.h\"\n\n")
            for f in batch:
                f_insns = funcs[f]
                extras = func_extra_entries.get(f, [])
                total_insns += len(f_insns)
                ordered_vas = sorted(f_insns.keys())
                labels = set(extras)
                if ordered_vas and ordered_vas[0] != f:
                    labels.add(f)
                for idx_i, va in enumerate(ordered_vas):
                    insn = f_insns[va]
                    fc = insn.flow_control
                    if fc in (FlowControl.UNCONDITIONAL_BRANCH, FlowControl.CONDITIONAL_BRANCH):
                        t = insn.near_branch_target
                        if t in f_insns:
                            labels.add(t)
                    elif fc == FlowControl.INDIRECT_BRANCH and va in jump_tables:
                        for t in jump_tables[va]:
                            if t in f_insns:
                                labels.add(t)
                    if fc not in (FlowControl.UNCONDITIONAL_BRANCH, FlowControl.INDIRECT_BRANCH, FlowControl.RETURN, FlowControl.EXCEPTION):
                        nip = insn.next_ip
                        next_in_order = ordered_vas[idx_i + 1] if (idx_i + 1 < len(ordered_vas)) else None
                        if next_in_order != nip and nip in f_insns:
                            labels.add(nip)

                if extras:
                    cf.write(f"static void fn_body_{f:08x}(AotCpu* __restrict cpu, uint32_t _entry) {{\n")
                else:
                    cf.write(f"AOT_HIDDEN void fn_{f:08x}(AotCpu* __restrict cpu) {{\n")
                cf.write("    uint8_t* __restrict mem = cpu->mem;\n")
                cf.write("    (void)mem;\n")
                if extras:
                    cf.write("    switch (_entry) {\n")
                    cf.write("      case 0: break;\n")
                    for ex in extras:
                        cf.write(f"      case 0x{ex:08x}u: goto L_{ex:08x};\n")
                    cf.write("    }\n")
                if ordered_vas and ordered_vas[0] != f:
                    cf.write(f"    goto L_{f:08x};\n")
                for idx_i, va in enumerate(ordered_vas):
                    insn = f_insns[va]
                    if va in labels:
                        cf.write(f"L_{va:08x}:\n")
                    stmt_lines = emit_insn(insn, f, f_insns, func_entries, jump_tables, unhandled)
                    for sl in stmt_lines:
                        cf.write("    " + sl + "\n")
                    fc = insn.flow_control
                    if fc not in (FlowControl.UNCONDITIONAL_BRANCH, FlowControl.INDIRECT_BRANCH, FlowControl.RETURN, FlowControl.EXCEPTION):
                        nip = insn.next_ip
                        next_in_order = ordered_vas[idx_i + 1] if (idx_i + 1 < len(ordered_vas)) else None
                        if next_in_order != nip:
                            if nip in f_insns:
                                cf.write(f"    goto L_{nip:08x};\n")
                            elif nip in func_entries:
                                cf.write(f"    fn_{nip:08x}(cpu); return;\n")
                            else:
                                cf.write(f"    cpu->eip = 0x{nip:08x}u; return;\n")
                cf.write("}\n")
                if extras:
                    cf.write(f"AOT_HIDDEN void fn_{f:08x}(AotCpu* __restrict cpu) {{ fn_body_{f:08x}(cpu, 0u); }}\n")
                    for ex in extras:
                        cf.write(f"AOT_HIDDEN void fn_{ex:08x}(AotCpu* __restrict cpu) {{ fn_body_{f:08x}(cpu, 0x{ex:08x}u); }}\n")
                cf.write("\n")

    # Emit dispatch table file
    dname = f"{mod_name}_dispatch.c"
    dpath = os.path.join(out_dir, dname)
    c_files.append(dname)
    with open(dpath, "w", encoding="utf-8") as df:
        df.write(f"#include \"{mod_name}_decl.h\"\n\n")
        df.write(f"const uint32_t k_{mod_name}_base = 0x{pe['code_start']:08x}u;\n")
        df.write(f"const uint32_t k_{mod_name}_end = 0x{pe['code_end']:08x}u;\n")
        df.write(f"const uint32_t k_{mod_name}_func_count = {len(all_dispatch_entries)}u;\n")
        df.write(f"const AotFuncEntry k_{mod_name}_funcs[] = {{\n")
        for f in all_dispatch_entries:
            df.write(f"    {{ 0x{f:08x}u, fn_{f:08x} }},\n")
        df.write("};\n")

    mnem_map = {getattr(Mnemonic, name): name for name in dir(Mnemonic) if not name.startswith("_")}
    uh_str = ", ".join(f"{mnem_map[k]}:{v}" for k, v in unhandled.most_common(15))
    print(f"[{mod_name}] base=0x{target_base:08x} funcs={len(sorted_entries)} (+{len(owner_of_ret)} setjmp) insns={total_insns} files={len(c_files)} unhandled=[{uh_str}]")
    return c_files


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dll", required=True)
    ap.add_argument("--name", required=True)
    ap.add_argument("--base", required=True, type=lambda s: int(s, 0))
    ap.add_argument("--out", required=True)
    ap.add_argument("--chunk", type=int, default=300)
    args = ap.parse_args()
    generate_c(args.dll, args.name, args.base, args.out, args.chunk)

if __name__ == "__main__":
    main()
