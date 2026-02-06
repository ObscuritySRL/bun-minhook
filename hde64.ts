import type { Hde64Result } from './types.ts';

// Table entry flags (from table64.h)
export const C_NONE = 0x00;
export const C_MODRM = 0x01;
export const C_IMM8 = 0x02;
export const C_IMM16 = 0x04;
export const C_IMM_P66 = 0x10;
export const C_REL8 = 0x20;
export const C_REL32 = 0x40;
export const C_GROUP = 0x80;
export const C_ERROR = 0xff;

// Prefix flags (from table64.h)
export const PRE_ANY = 0x00;
export const PRE_NONE = 0x01;
export const PRE_F2 = 0x02;
export const PRE_F3 = 0x04;
export const PRE_66 = 0x08;
export const PRE_67 = 0x10;
export const PRE_LOCK = 0x20;
export const PRE_SEG = 0x40;
export const PRE_ALL = 0xff;

// Table section offsets (from table64.h)
export const DELTA_OPCODES = 0x4a;
export const DELTA_FPU_REG = 0xfd;
export const DELTA_FPU_MODRM = 0x104;
export const DELTA_PREFIXES = 0x13c;
export const DELTA_OP_LOCK_OK = 0x1ae;
export const DELTA_OP2_LOCK_OK = 0x1c6;
export const DELTA_OP_ONLY_MEM = 0x1d8;
export const DELTA_OP2_ONLY_MEM = 0x1e7;

// HDE64 flags (from hde64.h)
export const F_MODRM = 0x00000001;
export const F_SIB = 0x00000002;
export const F_IMM8 = 0x00000004;
export const F_IMM16 = 0x00000008;
export const F_IMM32 = 0x00000010;
export const F_IMM64 = 0x00000020;
export const F_DISP8 = 0x00000040;
export const F_DISP16 = 0x00000080;
export const F_DISP32 = 0x00000100;
export const F_RELATIVE = 0x00000200;
export const F_ERROR = 0x00001000;
export const F_ERROR_OPCODE = 0x00002000;
export const F_ERROR_LENGTH = 0x00004000;
export const F_ERROR_LOCK = 0x00008000;
export const F_ERROR_OPERAND = 0x00010000;
export const F_PREFIX_REPNZ = 0x01000000;
export const F_PREFIX_REPX = 0x02000000;
export const F_PREFIX_REP = 0x03000000;
export const F_PREFIX_66 = 0x04000000;
export const F_PREFIX_67 = 0x08000000;
export const F_PREFIX_LOCK = 0x10000000;
export const F_PREFIX_SEG = 0x20000000;
export const F_PREFIX_REX = 0x40000000;
export const F_PREFIX_ANY = 0x7f000000;

// Segment prefix byte values (from hde64.h)
export const PREFIX_SEGMENT_CS = 0x2e;
export const PREFIX_SEGMENT_DS = 0x3e;
export const PREFIX_SEGMENT_ES = 0x26;
export const PREFIX_SEGMENT_FS = 0x64;
export const PREFIX_SEGMENT_GS = 0x65;
export const PREFIX_SEGMENT_SS = 0x36;
export const PREFIX_LOCK = 0xf0;
export const PREFIX_REPNZ = 0xf2;
export const PREFIX_REPX = 0xf3;
export const PREFIX_OPERAND_SIZE = 0x66;
export const PREFIX_ADDRESS_SIZE = 0x67;

// prettier-ignore
export const hde64Table = new Uint8Array([
	0xa5,0xaa,0xa5,0xb8,0xa5,0xaa,0xa5,0xaa,0xa5,0xb8,0xa5,0xb8,0xa5,0xb8,0xa5,
	0xb8,0xc0,0xc0,0xc0,0xc0,0xc0,0xc0,0xc0,0xc0,0xac,0xc0,0xcc,0xc0,0xa1,0xa1,
	0xa1,0xa1,0xb1,0xa5,0xa5,0xa6,0xc0,0xc0,0xd7,0xda,0xe0,0xc0,0xe4,0xc0,0xea,
	0xea,0xe0,0xe0,0x98,0xc8,0xee,0xf1,0xa5,0xd3,0xa5,0xa5,0xa1,0xea,0x9e,0xc0,
	0xc0,0xc2,0xc0,0xe6,0x03,0x7f,0x11,0x7f,0x01,0x7f,0x01,0x3f,0x01,0x01,0xab,
	0x8b,0x90,0x64,0x5b,0x5b,0x5b,0x5b,0x5b,0x92,0x5b,0x5b,0x76,0x90,0x92,0x92,
	0x5b,0x5b,0x5b,0x5b,0x5b,0x5b,0x5b,0x5b,0x5b,0x5b,0x5b,0x5b,0x6a,0x73,0x90,
	0x5b,0x52,0x52,0x52,0x52,0x5b,0x5b,0x5b,0x5b,0x77,0x7c,0x77,0x85,0x5b,0x5b,
	0x70,0x5b,0x7a,0xaf,0x76,0x76,0x5b,0x5b,0x5b,0x5b,0x5b,0x5b,0x5b,0x5b,0x5b,
	0x5b,0x5b,0x86,0x01,0x03,0x01,0x04,0x03,0xd5,0x03,0xd5,0x03,0xcc,0x01,0xbc,
	0x03,0xf0,0x03,0x03,0x04,0x00,0x50,0x50,0x50,0x50,0xff,0x20,0x20,0x20,0x20,
	0x01,0x01,0x01,0x01,0xc4,0x02,0x10,0xff,0xff,0xff,0x01,0x00,0x03,0x11,0xff,
	0x03,0xc4,0xc6,0xc8,0x02,0x10,0x00,0xff,0xcc,0x01,0x01,0x01,0x00,0x00,0x00,
	0x00,0x01,0x01,0x03,0x01,0xff,0xff,0xc0,0xc2,0x10,0x11,0x02,0x03,0x01,0x01,
	0x01,0xff,0xff,0xff,0x00,0x00,0x00,0xff,0x00,0x00,0xff,0xff,0xff,0xff,0x10,
	0x10,0x10,0x10,0x02,0x10,0x00,0x00,0xc6,0xc8,0x02,0x02,0x02,0x02,0x06,0x00,
	0x04,0x00,0x02,0xff,0x00,0xc0,0xc2,0x01,0x01,0x03,0x03,0x03,0xca,0x40,0x00,
	0x0a,0x00,0x04,0x00,0x00,0x00,0x00,0x7f,0x00,0x33,0x01,0x00,0x00,0x00,0x00,
	0x00,0x00,0xff,0xbf,0xff,0xff,0x00,0x00,0x00,0x00,0x07,0x00,0x00,0xff,0x00,
	0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xff,0xff,
	0x00,0x00,0x00,0xbf,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x7f,0x00,0x00,
	0xff,0x40,0x40,0x40,0x40,0x41,0x49,0x40,0x40,0x40,0x40,0x4c,0x42,0x40,0x40,
	0x40,0x40,0x40,0x40,0x40,0x40,0x4f,0x44,0x53,0x40,0x40,0x40,0x44,0x57,0x43,
	0x5c,0x40,0x60,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,
	0x40,0x40,0x64,0x66,0x6e,0x6b,0x40,0x40,0x6a,0x46,0x40,0x40,0x44,0x46,0x40,
	0x40,0x5b,0x44,0x40,0x40,0x00,0x00,0x00,0x00,0x06,0x06,0x06,0x06,0x01,0x06,
	0x06,0x02,0x06,0x06,0x00,0x06,0x00,0x0a,0x0a,0x00,0x00,0x00,0x02,0x07,0x07,
	0x06,0x02,0x0d,0x06,0x06,0x06,0x0e,0x05,0x05,0x02,0x02,0x00,0x00,0x04,0x04,
	0x04,0x04,0x05,0x06,0x06,0x06,0x00,0x00,0x00,0x0e,0x00,0x00,0x08,0x00,0x10,
	0x00,0x18,0x00,0x20,0x00,0x28,0x00,0x30,0x00,0x80,0x01,0x82,0x01,0x86,0x00,
	0xf6,0xcf,0xfe,0x3f,0xab,0x00,0xb0,0x00,0xb1,0x00,0xb3,0x00,0xba,0xf8,0xbb,
	0x00,0xc0,0x00,0xc1,0x00,0xc7,0xbf,0x62,0xff,0x00,0x8d,0xff,0x00,0xc4,0xff,
	0x00,0xc5,0xff,0x00,0xff,0xff,0xeb,0x01,0xff,0x0e,0x12,0x08,0x00,0x13,0x09,
	0x00,0x16,0x08,0x00,0x17,0x09,0x00,0x2b,0x09,0x00,0xae,0xff,0x07,0xb2,0xff,
	0x00,0xb4,0xff,0x00,0xb5,0xff,0x00,0xc3,0x01,0x00,0xc7,0xff,0xbf,0xe7,0x08,
	0x00,0xf0,0x02,0x00,
]);

export function createHde64Result(): Hde64Result {
  return {
    displacement8: 0,
    displacement16: 0,
    displacement32: 0,
    flags: 0,
    immediate8: 0,
    immediate16: 0,
    immediate32: 0,
    immediate64: 0n,
    length: 0,
    modrm: 0,
    modrmMod: 0,
    modrmReg: 0,
    modrmRm: 0,
    opcode: 0,
    opcode2: 0,
    rex: 0,
    rexB: 0,
    rexR: 0,
    rexW: 0,
    rexX: 0,
    sib: 0,
    sibBase: 0,
    sibIndex: 0,
    sibScale: 0,
  };
}

function readUint16LE(data: Uint8Array, offset: number): number {
  return data[offset]! | (data[offset + 1]! << 8);
}

function readUint32LE(data: Uint8Array, offset: number): number {
  return (data[offset]! | (data[offset + 1]! << 8) | (data[offset + 2]! << 16) | (data[offset + 3]! << 24)) >>> 0;
}

function readUint64LE(data: Uint8Array, offset: number): bigint {
  const low = BigInt(readUint32LE(data, offset));
  const high = BigInt(readUint32LE(data, offset + 4));
  return low | (high << 32n);
}

export function hde64Decode(code: Uint8Array, offset = 0): Hde64Result {
  const hs = createHde64Result();
  let p = offset;
  let c: number;
  let pref = 0;
  let htOffset = 0;
  let op64 = 0;
  let dispSize = 0;

  // Parse prefixes (max 16)
  let prefixDone = false;
  for (let x = 16; x > 0 && !prefixDone; x--) {
    c = code[p++]!;
    switch (c) {
      case 0xf3:
        pref |= PRE_F3;
        break;
      case 0xf2:
        pref |= PRE_F2;
        break;
      case 0xf0:
        pref |= PRE_LOCK;
        break;
      case 0x26:
      case 0x2e:
      case 0x36:
      case 0x3e:
      case 0x64:
      case 0x65:
        pref |= PRE_SEG;
        break;
      case 0x66:
        pref |= PRE_66;
        break;
      case 0x67:
        pref |= PRE_67;
        break;
      default:
        prefixDone = true;
        break;
    }
  }

  hs.flags = (pref << 23) >>> 0;

  if (!pref) pref |= PRE_NONE;

  // REX prefix
  let errorOpcode = false;
  if ((c! & 0xf0) === 0x40) {
    hs.flags |= F_PREFIX_REX;
    hs.rex = c!;
    hs.rexW = (c! & 0xf) >> 3;
    if (hs.rexW && (code[p]! & 0xf8) === 0xb8) op64++;
    hs.rexR = (c! & 7) >> 2;
    hs.rexX = (c! & 3) >> 1;
    hs.rexB = c! & 1;
    c = code[p++]!;
    if ((c & 0xf0) === 0x40) {
      errorOpcode = true;
    }
  }

  // Opcode
  let opcode: number;
  if (!errorOpcode) {
    hs.opcode = c!;
    if (c! === 0x0f) {
      c = code[p++]!;
      hs.opcode2 = c;
      htOffset = DELTA_OPCODES;
    } else if (c! >= 0xa0 && c! <= 0xa3) {
      op64++;
      if (pref & PRE_67) pref |= PRE_66;
      else pref &= ~PRE_66;
    }
  }

  opcode = c!;
  const tableIndex = hde64Table[htOffset + (opcode >>> 2)]!;
  let cflags = hde64Table[htOffset + tableIndex + (opcode & 3)]!;

  if (cflags === C_ERROR || errorOpcode) {
    hs.flags |= F_ERROR | F_ERROR_OPCODE;
    cflags = 0;
    if ((opcode & ~2) === 0x24) cflags++;
  }

  // Group handling
  let x = 0;
  if (cflags & C_GROUP) {
    const groupOffset = htOffset + (cflags & 0x7f);
    const t = readUint16LE(hde64Table, groupOffset);
    cflags = t & 0xff;
    x = (t >> 8) & 0xff;
  }

  // Prefix validation for two-byte opcodes
  if (hs.opcode2) {
    const prefHtOffset = DELTA_PREFIXES;
    const prefTableIndex = hde64Table[prefHtOffset + (opcode >>> 2)]!;
    if (hde64Table[prefHtOffset + prefTableIndex + (opcode & 3)]! & pref) hs.flags |= F_ERROR | F_ERROR_OPCODE;
  }

  // ModR/M processing
  let mMod = 0,
    mReg = 0,
    mRm = 0;
  let errorOperand = false;

  if (cflags & C_MODRM) {
    hs.flags |= F_MODRM;
    c = code[p++]!;
    hs.modrm = c;
    hs.modrmMod = mMod = c >> 6;
    hs.modrmRm = mRm = c & 7;
    hs.modrmReg = mReg = (c & 0x3f) >> 3;

    if (x && (x << mReg) & 0x80) hs.flags |= F_ERROR | F_ERROR_OPCODE;

    // FPU opcode validation
    if (!hs.opcode2 && opcode >= 0xd9 && opcode <= 0xdf) {
      let t = opcode - 0xd9;
      if (mMod === 3) {
        t = (hde64Table[DELTA_FPU_MODRM + t * 8 + mReg]! << mRm) & 0xff;
      } else {
        t = (hde64Table[DELTA_FPU_REG + t]! << mReg) & 0xff;
      }
      if (t & 0x80) hs.flags |= F_ERROR | F_ERROR_OPCODE;
    }

    // LOCK prefix validation
    if (pref & PRE_LOCK) {
      if (mMod === 3) {
        hs.flags |= F_ERROR | F_ERROR_LOCK;
      } else {
        let lockHtOffset: number;
        let tableEnd: number;
        let op = opcode;
        if (hs.opcode2) {
          lockHtOffset = DELTA_OP2_LOCK_OK;
          tableEnd = lockHtOffset + (DELTA_OP_ONLY_MEM - DELTA_OP2_LOCK_OK);
        } else {
          lockHtOffset = DELTA_OP_LOCK_OK;
          tableEnd = lockHtOffset + (DELTA_OP2_LOCK_OK - DELTA_OP_LOCK_OK);
          op &= ~1;
        }
        let lockError = true;
        for (let i = lockHtOffset; i < tableEnd; i += 2) {
          if (hde64Table[i]! === op) {
            if (!((hde64Table[i + 1]! << mReg) & 0x80)) lockError = false;
            break;
          }
        }
        if (lockError) hs.flags |= F_ERROR | F_ERROR_LOCK;
      }
    }

    // Operand validation for two-byte opcodes
    if (hs.opcode2) {
      switch (opcode) {
        case 0x20:
        case 0x22:
          mMod = 3;
          if (mReg > 4 || mReg === 1) errorOperand = true;
          break;
        case 0x21:
        case 0x23:
          mMod = 3;
          if (mReg === 4 || mReg === 5) errorOperand = true;
          break;
      }
    } else {
      switch (opcode) {
        case 0x8c:
          if (mReg > 5) errorOperand = true;
          break;
        case 0x8e:
          if (mReg === 1 || mReg > 5) errorOperand = true;
          break;
      }
    }

    // Memory-only operand validation
    if (!errorOperand) {
      if (mMod === 3) {
        let memHtOffset: number;
        let memTableEnd: number;
        if (hs.opcode2) {
          memHtOffset = DELTA_OP2_ONLY_MEM;
          memTableEnd = hde64Table.length;
        } else {
          memHtOffset = DELTA_OP_ONLY_MEM;
          memTableEnd = DELTA_OP2_ONLY_MEM;
        }
        for (let i = memHtOffset; i < memTableEnd; i += 3) {
          if (hde64Table[i]! === opcode) {
            if (hde64Table[i + 1]! & pref && !((hde64Table[i + 2]! << mReg) & 0x80)) errorOperand = true;
            break;
          }
        }
      } else if (hs.opcode2) {
        switch (opcode) {
          case 0x50:
          case 0xd7:
          case 0xf7:
            if (pref & (PRE_NONE | PRE_66)) errorOperand = true;
            break;
          case 0xd6:
            if (pref & (PRE_F2 | PRE_F3)) errorOperand = true;
            break;
          case 0xc5:
            errorOperand = true;
            break;
        }
      }
    }

    if (errorOperand) hs.flags |= F_ERROR | F_ERROR_OPERAND;

    // SIB and displacement — read the next byte (ModR/M's "c" in original is already consumed)
    c = code[p++]!;
    if (mReg <= 1) {
      if (opcode === 0xf6) cflags |= C_IMM8;
      else if (opcode === 0xf7) cflags |= C_IMM_P66;
    }

    switch (mMod) {
      case 0:
        if (pref & PRE_67) {
          if (mRm === 6) dispSize = 2;
        } else {
          if (mRm === 5) dispSize = 4;
        }
        break;
      case 1:
        dispSize = 1;
        break;
      case 2:
        dispSize = 2;
        if (!(pref & PRE_67)) dispSize <<= 1;
        break;
    }

    if (mMod !== 3 && mRm === 4) {
      hs.flags |= F_SIB;
      p++;
      hs.sib = c;
      hs.sibScale = c >> 6;
      hs.sibIndex = (c & 0x3f) >> 3;
      hs.sibBase = c & 7;
      if (hs.sibBase === 5 && !(mMod & 1)) dispSize = 4;
    }

    p--;
    switch (dispSize) {
      case 1:
        hs.flags |= F_DISP8;
        hs.displacement8 = code[p]!;
        break;
      case 2:
        hs.flags |= F_DISP16;
        hs.displacement16 = readUint16LE(code, p);
        break;
      case 4:
        hs.flags |= F_DISP32;
        hs.displacement32 = readUint32LE(code, p);
        break;
    }
    p += dispSize;
  } else if (pref & PRE_LOCK) {
    hs.flags |= F_ERROR | F_ERROR_LOCK;
  }

  // Immediate value processing.
  // The C code uses gotos (disasm_done, rel32_ok, imm16_ok) for control flow.
  // disasm_done: skip all remaining immediate processing.
  // rel32_ok: jump to the C_REL32 body, skipping C_IMM16/C_IMM8.
  // imm16_ok: jump to the C_IMM16 body, then fall through to C_IMM8 and C_REL*.
  let disasmDone = false;

  if (cflags & C_IMM_P66) {
    if (cflags & C_REL32) {
      if (pref & PRE_66) {
        // goto disasm_done after setting IMM16 | RELATIVE
        hs.flags |= F_IMM16 | F_RELATIVE;
        hs.immediate16 = readUint16LE(code, p);
        p += 2;
        disasmDone = true;
      } else {
        // goto rel32_ok — process rel32 then done
        hs.flags |= F_IMM32 | F_RELATIVE;
        hs.immediate32 = readUint32LE(code, p);
        p += 4;
        disasmDone = true;
      }
    }
    if (!disasmDone) {
      if (op64) {
        hs.flags |= F_IMM64;
        hs.immediate64 = readUint64LE(code, p);
        p += 8;
      } else if (!(pref & PRE_66)) {
        hs.flags |= F_IMM32;
        hs.immediate32 = readUint32LE(code, p);
        p += 4;
      } else {
        // goto imm16_ok — inline the C_IMM16 body, then fall through
        hs.flags |= F_IMM16;
        hs.immediate16 = readUint16LE(code, p);
        p += 2;
      }
    }
  }

  if (!disasmDone) {
    if (cflags & C_IMM16) {
      hs.flags |= F_IMM16;
      hs.immediate16 = readUint16LE(code, p);
      p += 2;
    }
    if (cflags & C_IMM8) {
      hs.flags |= F_IMM8;
      hs.immediate8 = code[p++]!;
    }

    if (cflags & C_REL32) {
      hs.flags |= F_IMM32 | F_RELATIVE;
      hs.immediate32 = readUint32LE(code, p);
      p += 4;
    } else if (cflags & C_REL8) {
      hs.flags |= F_IMM8 | F_RELATIVE;
      hs.immediate8 = code[p++]!;
    }
  }

  // Calculate length
  hs.length = p - offset;
  if (hs.length > 15) {
    hs.flags |= F_ERROR | F_ERROR_LENGTH;
    hs.length = 15;
  }

  return hs;
}
