import { describe, expect, test } from 'bun:test';
import { F_DISP32, F_DISP8, F_ERROR, F_IMM8, F_IMM16, F_IMM32, F_IMM64, F_MODRM, F_PREFIX_66, F_PREFIX_REPX, F_PREFIX_REX, F_PREFIX_SEG, F_RELATIVE, F_SIB, hde64Decode } from './hde64.ts';

describe('hde64Decode', () => {
  describe('common prologues', () => {
    test('push rbp (0x55) — 1 byte', () => {
      const hs = hde64Decode(new Uint8Array([0x55]));
      expect(hs.length).toBe(1);
      expect(hs.opcode).toBe(0x55);
      expect(hs.flags & F_ERROR).toBe(0);
    });

    test('mov rbp, rsp (48 89 E5) — 3 bytes', () => {
      const hs = hde64Decode(new Uint8Array([0x48, 0x89, 0xe5]));
      expect(hs.length).toBe(3);
      expect(hs.opcode).toBe(0x89);
      expect(hs.flags & F_PREFIX_REX).toBe(F_PREFIX_REX);
      expect(hs.flags & F_MODRM).toBe(F_MODRM);
      expect(hs.rexW).toBe(1);
      expect(hs.modrmMod).toBe(3);
      expect(hs.modrmRm).toBe(5);
      expect(hs.modrmReg).toBe(4);
    });

    test('sub rsp, imm8 (48 83 EC xx) — 4 bytes', () => {
      const hs = hde64Decode(new Uint8Array([0x48, 0x83, 0xec, 0x28]));
      expect(hs.length).toBe(4);
      expect(hs.opcode).toBe(0x83);
      expect(hs.flags & F_PREFIX_REX).toBe(F_PREFIX_REX);
      expect(hs.flags & F_MODRM).toBe(F_MODRM);
      expect(hs.flags & F_IMM8).toBe(F_IMM8);
      expect(hs.immediate8).toBe(0x28);
    });

    test('sub rsp, imm32 (48 81 EC xxxxxxxx) — 7 bytes', () => {
      const hs = hde64Decode(new Uint8Array([0x48, 0x81, 0xec, 0x00, 0x01, 0x00, 0x00]));
      expect(hs.length).toBe(7);
      expect(hs.opcode).toBe(0x81);
      expect(hs.flags & F_PREFIX_REX).toBe(F_PREFIX_REX);
      expect(hs.flags & F_MODRM).toBe(F_MODRM);
      expect(hs.flags & F_IMM32).toBe(F_IMM32);
      expect(hs.immediate32).toBe(0x100);
    });

    test('ret (0xC3) — 1 byte', () => {
      const hs = hde64Decode(new Uint8Array([0xc3]));
      expect(hs.length).toBe(1);
      expect(hs.opcode).toBe(0xc3);
      expect(hs.flags & F_ERROR).toBe(0);
    });

    test('ret imm16 (C2 xxxx) — 3 bytes', () => {
      const hs = hde64Decode(new Uint8Array([0xc2, 0x08, 0x00]));
      expect(hs.length).toBe(3);
      expect(hs.opcode).toBe(0xc2);
      expect(hs.flags & F_IMM16).toBe(F_IMM16);
      expect(hs.immediate16).toBe(8);
    });

    test('nop (0x90) — 1 byte', () => {
      const hs = hde64Decode(new Uint8Array([0x90]));
      expect(hs.length).toBe(1);
      expect(hs.opcode).toBe(0x90);
      expect(hs.flags & F_ERROR).toBe(0);
    });

    test('int3 (0xCC) — 1 byte', () => {
      const hs = hde64Decode(new Uint8Array([0xcc]));
      expect(hs.length).toBe(1);
      expect(hs.opcode).toBe(0xcc);
      expect(hs.flags & F_ERROR).toBe(0);
    });
  });

  describe('RIP-relative instructions', () => {
    test('mov rax, [rip+disp32] (48 8B 05 xxxxxxxx) — 7 bytes', () => {
      const hs = hde64Decode(new Uint8Array([0x48, 0x8b, 0x05, 0x10, 0x20, 0x30, 0x00]));
      expect(hs.length).toBe(7);
      expect(hs.opcode).toBe(0x8b);
      expect(hs.flags & F_PREFIX_REX).toBe(F_PREFIX_REX);
      expect(hs.flags & F_MODRM).toBe(F_MODRM);
      expect(hs.flags & F_DISP32).toBe(F_DISP32);
      expect(hs.modrmMod).toBe(0);
      expect(hs.modrmRm).toBe(5);
      expect(hs.displacement32).toBe(0x00302010);
    });

    test('lea rcx, [rip+disp32] (48 8D 0D xxxxxxxx) — 7 bytes', () => {
      const hs = hde64Decode(new Uint8Array([0x48, 0x8d, 0x0d, 0xaa, 0xbb, 0xcc, 0xdd]));
      expect(hs.length).toBe(7);
      expect(hs.opcode).toBe(0x8d);
      expect(hs.flags & F_MODRM).toBe(F_MODRM);
      expect(hs.flags & F_DISP32).toBe(F_DISP32);
      expect(hs.modrmMod).toBe(0);
      expect(hs.modrmRm).toBe(5);
      expect(hs.displacement32).toBe(0xddccbbaa);
    });

    test('RIP-relative detection: modrm & 0xC7 === 0x05', () => {
      // mov rax, [rip+0] — modrm = 0x05
      const hs = hde64Decode(new Uint8Array([0x48, 0x8b, 0x05, 0x00, 0x00, 0x00, 0x00]));
      expect(hs.modrm & 0xc7).toBe(0x05);
      expect(hs.flags & F_DISP32).toBe(F_DISP32);
    });
  });

  describe('jumps and calls', () => {
    test('jmp rel8 (EB xx) — 2 bytes', () => {
      const hs = hde64Decode(new Uint8Array([0xeb, 0x10]));
      expect(hs.length).toBe(2);
      expect(hs.opcode).toBe(0xeb);
      expect(hs.flags & F_IMM8).toBe(F_IMM8);
      expect(hs.flags & F_RELATIVE).toBe(F_RELATIVE);
      expect(hs.immediate8).toBe(0x10);
    });

    test('jmp rel32 (E9 xxxxxxxx) — 5 bytes', () => {
      const hs = hde64Decode(new Uint8Array([0xe9, 0x00, 0x10, 0x00, 0x00]));
      expect(hs.length).toBe(5);
      expect(hs.opcode).toBe(0xe9);
      expect(hs.flags & F_IMM32).toBe(F_IMM32);
      expect(hs.flags & F_RELATIVE).toBe(F_RELATIVE);
      expect(hs.immediate32).toBe(0x1000);
    });

    test('call rel32 (E8 xxxxxxxx) — 5 bytes', () => {
      const hs = hde64Decode(new Uint8Array([0xe8, 0xff, 0xff, 0xff, 0xff]));
      expect(hs.length).toBe(5);
      expect(hs.opcode).toBe(0xe8);
      expect(hs.flags & F_IMM32).toBe(F_IMM32);
      expect(hs.flags & F_RELATIVE).toBe(F_RELATIVE);
      expect(hs.immediate32).toBe(0xffffffff);
    });

    test('jcc rel8 (7x xx) — 2 bytes, je', () => {
      const hs = hde64Decode(new Uint8Array([0x74, 0x05]));
      expect(hs.length).toBe(2);
      expect(hs.opcode).toBe(0x74);
      expect(hs.flags & F_IMM8).toBe(F_IMM8);
      expect(hs.flags & F_RELATIVE).toBe(F_RELATIVE);
      expect(hs.immediate8).toBe(0x05);
    });

    test('jcc rel8 (7x xx) — 2 bytes, jne', () => {
      const hs = hde64Decode(new Uint8Array([0x75, 0xfe]));
      expect(hs.length).toBe(2);
      expect(hs.opcode).toBe(0x75);
      expect(hs.flags & F_IMM8).toBe(F_IMM8);
      expect(hs.flags & F_RELATIVE).toBe(F_RELATIVE);
      expect(hs.immediate8).toBe(0xfe);
    });

    test('jcc rel32 (0F 8x xxxxxxxx) — 6 bytes, je', () => {
      const hs = hde64Decode(new Uint8Array([0x0f, 0x84, 0x00, 0x01, 0x00, 0x00]));
      expect(hs.length).toBe(6);
      expect(hs.opcode).toBe(0x0f);
      expect(hs.opcode2).toBe(0x84);
      expect(hs.flags & F_IMM32).toBe(F_IMM32);
      expect(hs.flags & F_RELATIVE).toBe(F_RELATIVE);
      expect(hs.immediate32).toBe(0x100);
    });

    test('jcc rel32 (0F 8x xxxxxxxx) — 6 bytes, jne', () => {
      const hs = hde64Decode(new Uint8Array([0x0f, 0x85, 0xff, 0x00, 0x00, 0x00]));
      expect(hs.length).toBe(6);
      expect(hs.opcode).toBe(0x0f);
      expect(hs.opcode2).toBe(0x85);
      expect(hs.flags & F_IMM32).toBe(F_IMM32);
      expect(hs.flags & F_RELATIVE).toBe(F_RELATIVE);
      expect(hs.immediate32).toBe(0xff);
    });
  });

  describe('REX prefixes', () => {
    test('REX.W prefix decodes correctly', () => {
      // mov rax, rcx — 48 89 C8
      const hs = hde64Decode(new Uint8Array([0x48, 0x89, 0xc8]));
      expect(hs.flags & F_PREFIX_REX).toBe(F_PREFIX_REX);
      expect(hs.rex).toBe(0x48);
      expect(hs.rexW).toBe(1);
      expect(hs.rexR).toBe(0);
      expect(hs.rexX).toBe(0);
      expect(hs.rexB).toBe(0);
    });

    test('REX.WRB prefix decodes correctly', () => {
      // mov r8, r15 — 4D 89 F8
      const hs = hde64Decode(new Uint8Array([0x4d, 0x89, 0xf8]));
      expect(hs.flags & F_PREFIX_REX).toBe(F_PREFIX_REX);
      expect(hs.rex).toBe(0x4d);
      expect(hs.rexW).toBe(1);
      expect(hs.rexR).toBe(1);
      expect(hs.rexX).toBe(0);
      expect(hs.rexB).toBe(1);
    });

    test('REX.B alone extends register', () => {
      // push r12 — 41 54
      const hs = hde64Decode(new Uint8Array([0x41, 0x54]));
      expect(hs.flags & F_PREFIX_REX).toBe(F_PREFIX_REX);
      expect(hs.rex).toBe(0x41);
      expect(hs.rexW).toBe(0);
      expect(hs.rexB).toBe(1);
      expect(hs.opcode).toBe(0x54);
      expect(hs.length).toBe(2);
    });
  });

  describe('multi-byte opcodes', () => {
    test('movzx eax, byte ptr [rcx] (0F B6 01) — 3 bytes', () => {
      const hs = hde64Decode(new Uint8Array([0x0f, 0xb6, 0x01]));
      expect(hs.length).toBe(3);
      expect(hs.opcode).toBe(0x0f);
      expect(hs.opcode2).toBe(0xb6);
      expect(hs.flags & F_MODRM).toBe(F_MODRM);
    });

    test('movsx rax, byte ptr [rcx] (48 0F BE 01) — 4 bytes', () => {
      const hs = hde64Decode(new Uint8Array([0x48, 0x0f, 0xbe, 0x01]));
      expect(hs.length).toBe(4);
      expect(hs.opcode).toBe(0x0f);
      expect(hs.opcode2).toBe(0xbe);
      expect(hs.flags & F_MODRM).toBe(F_MODRM);
      expect(hs.flags & F_PREFIX_REX).toBe(F_PREFIX_REX);
    });

    test('nop dword [rax] (0F 1F 00) — 3 bytes', () => {
      const hs = hde64Decode(new Uint8Array([0x0f, 0x1f, 0x00]));
      expect(hs.length).toBe(3);
      expect(hs.opcode).toBe(0x0f);
      expect(hs.opcode2).toBe(0x1f);
      expect(hs.flags & F_MODRM).toBe(F_MODRM);
    });
  });

  describe('SIB byte', () => {
    test('mov [rsp+0x20], rcx (48 89 4C 24 20) — 5 bytes', () => {
      const hs = hde64Decode(new Uint8Array([0x48, 0x89, 0x4c, 0x24, 0x20]));
      expect(hs.length).toBe(5);
      expect(hs.flags & F_MODRM).toBe(F_MODRM);
      expect(hs.flags & F_SIB).toBe(F_SIB);
      expect(hs.flags & F_DISP8).toBe(F_DISP8);
      expect(hs.displacement8).toBe(0x20);
    });

    test('mov [rsp], rax (48 89 04 24) — 4 bytes', () => {
      const hs = hde64Decode(new Uint8Array([0x48, 0x89, 0x04, 0x24]));
      expect(hs.length).toBe(4);
      expect(hs.flags & F_MODRM).toBe(F_MODRM);
      expect(hs.flags & F_SIB).toBe(F_SIB);
      expect(hs.modrmMod).toBe(0);
      expect(hs.modrmRm).toBe(4);
    });
  });

  describe('segment and other prefixes', () => {
    test('gs:mov rax, [rsp+0x08] (65 48 8B 44 24 08) — 6 bytes', () => {
      const hs = hde64Decode(new Uint8Array([0x65, 0x48, 0x8b, 0x44, 0x24, 0x08]));
      expect(hs.length).toBe(6);
      expect(hs.flags & F_PREFIX_SEG).toBe(F_PREFIX_SEG);
      expect(hs.flags & F_PREFIX_REX).toBe(F_PREFIX_REX);
      expect(hs.flags & F_MODRM).toBe(F_MODRM);
      expect(hs.flags & F_SIB).toBe(F_SIB);
      expect(hs.flags & F_DISP8).toBe(F_DISP8);
    });

    test('rep movsb (F3 A4) — 2 bytes', () => {
      const hs = hde64Decode(new Uint8Array([0xf3, 0xa4]));
      expect(hs.length).toBe(2);
      expect(hs.flags & F_PREFIX_REPX).toBe(F_PREFIX_REPX);
    });
  });

  describe('immediate values', () => {
    test('mov eax, imm32 (B8 xxxxxxxx) — 5 bytes', () => {
      const hs = hde64Decode(new Uint8Array([0xb8, 0x78, 0x56, 0x34, 0x12]));
      expect(hs.length).toBe(5);
      expect(hs.opcode).toBe(0xb8);
      expect(hs.flags & F_IMM32).toBe(F_IMM32);
      expect(hs.immediate32).toBe(0x12345678);
    });

    test('mov rax, imm64 (48 B8 xxxxxxxx xxxxxxxx) — 10 bytes', () => {
      const hs = hde64Decode(new Uint8Array([0x48, 0xb8, 0xef, 0xcd, 0xab, 0x90, 0x78, 0x56, 0x34, 0x12]));
      expect(hs.length).toBe(10);
      expect(hs.opcode).toBe(0xb8);
      expect(hs.flags & F_IMM64).toBe(F_IMM64);
      expect(hs.immediate64).toBe(0x1234567890abcdefn);
    });

    test('push imm8 (6A xx) — 2 bytes', () => {
      const hs = hde64Decode(new Uint8Array([0x6a, 0x00]));
      expect(hs.length).toBe(2);
      expect(hs.opcode).toBe(0x6a);
      expect(hs.flags & F_IMM8).toBe(F_IMM8);
      expect(hs.immediate8).toBe(0);
    });

    test('push imm32 (68 xxxxxxxx) — 5 bytes', () => {
      const hs = hde64Decode(new Uint8Array([0x68, 0x00, 0x10, 0x00, 0x00]));
      expect(hs.length).toBe(5);
      expect(hs.opcode).toBe(0x68);
      expect(hs.flags & F_IMM32).toBe(F_IMM32);
      expect(hs.immediate32).toBe(0x1000);
    });

    test('operand size prefix: mov ax, imm16 (66 B8 xxxx) — 4 bytes', () => {
      const hs = hde64Decode(new Uint8Array([0x66, 0xb8, 0xcd, 0xab]));
      expect(hs.length).toBe(4);
      expect(hs.flags & F_PREFIX_66).toBe(F_PREFIX_66);
      expect(hs.flags & F_IMM16).toBe(F_IMM16);
      expect(hs.immediate16).toBe(0xabcd);
    });
  });

  describe('offset parameter', () => {
    test('decodes from specified offset', () => {
      // Padding + push rbp at offset 3
      const code = new Uint8Array([0x90, 0x90, 0x90, 0x55]);
      const hs = hde64Decode(code, 3);
      expect(hs.length).toBe(1);
      expect(hs.opcode).toBe(0x55);
    });

    test('decodes sequential instructions with offset', () => {
      // push rbp; mov rbp, rsp
      const code = new Uint8Array([0x55, 0x48, 0x89, 0xe5]);
      const hs1 = hde64Decode(code, 0);
      expect(hs1.length).toBe(1);
      const hs2 = hde64Decode(code, hs1.length);
      expect(hs2.length).toBe(3);
      expect(hs2.opcode).toBe(0x89);
    });
  });

  describe('full prologue sequences', () => {
    test('typical function prologue: push rbp; mov rbp, rsp; sub rsp, 0x20', () => {
      const code = new Uint8Array([
        0x55, // push rbp
        0x48,
        0x89,
        0xe5, // mov rbp, rsp
        0x48,
        0x83,
        0xec,
        0x20, // sub rsp, 0x20
      ]);
      let offset = 0;
      const hs1 = hde64Decode(code, offset);
      expect(hs1.length).toBe(1);
      offset += hs1.length;

      const hs2 = hde64Decode(code, offset);
      expect(hs2.length).toBe(3);
      offset += hs2.length;

      const hs3 = hde64Decode(code, offset);
      expect(hs3.length).toBe(4);
      offset += hs3.length;

      expect(offset).toBe(8);
    });

    test('Windows x64 prologue: sub rsp, 0x28; mov [rsp+0x30], rcx', () => {
      const code = new Uint8Array([
        0x48,
        0x83,
        0xec,
        0x28, // sub rsp, 0x28
        0x48,
        0x89,
        0x4c,
        0x24,
        0x30, // mov [rsp+0x30], rcx
      ]);
      let offset = 0;
      const hs1 = hde64Decode(code, offset);
      expect(hs1.length).toBe(4);
      offset += hs1.length;

      const hs2 = hde64Decode(code, offset);
      expect(hs2.length).toBe(5);
      offset += hs2.length;

      expect(offset).toBe(9);
    });

    test('hot-patched function: mov edi, edi; push ebp (in 64-bit context)', () => {
      // 5-byte NOP padding (0F 1F 44 00 00) followed by function start
      const code = new Uint8Array([
        0x0f,
        0x1f,
        0x44,
        0x00,
        0x00, // nop dword [rax+rax*1+0x00]
        0x55, // push rbp
      ]);
      let offset = 0;
      const hs1 = hde64Decode(code, offset);
      expect(hs1.length).toBe(5);
      offset += hs1.length;

      const hs2 = hde64Decode(code, offset);
      expect(hs2.length).toBe(1);
      expect(hs2.opcode).toBe(0x55);
    });
  });

  describe('F_ERROR flag', () => {
    test('double REX prefix sets F_ERROR', () => {
      // Two consecutive REX prefixes: 0x48 0x48 0x89 0xE5
      const hs = hde64Decode(new Uint8Array([0x48, 0x48, 0x89, 0xe5]));
      expect(hs.flags & F_ERROR).toBe(F_ERROR);
    });
  });
});
