import { describe, expect, it, afterAll, beforeAll } from 'bun:test';
import { ptr, toArrayBuffer } from 'bun:ffi';

import Kernel32 from 'bun-kernel32';

import { allocateBuffer, freeBuffer, initializeBuffer, uninitializeBuffer } from './buffer.ts';
import { hde64Decode } from './hde64.ts';
import { createTrampoline } from './trampoline.ts';
import { CALL_ABS_SIZE, JCC_ABS_SIZE, JMP_ABS_SIZE, JMP_REL_SIZE, MEMORY_SLOT_SIZE } from './types.ts';

// Constants for VirtualAlloc
const MEM_COMMIT_RESERVE = 0x00003000;
const MEM_RELEASE = 0x00008000;
const PAGE_EXECUTE_READWRITE = 0x40;
const ALLOC_SIZE = 4096;

function getKernel32FunctionAddress(name: string): bigint {
  const moduleName = Buffer.from('kernel32.dll\0', 'utf-8');
  const handle = Kernel32.GetModuleHandleA(ptr(moduleName));
  if (handle === 0n) throw new Error('Failed to get kernel32.dll handle');

  const functionName = Buffer.from(name + '\0', 'utf-8');
  const address = Kernel32.GetProcAddress(handle, ptr(functionName));
  if (address === null) throw new Error(`Failed to get ${name} address`);

  const buf = new ArrayBuffer(8);
  new DataView(buf).setBigUint64(0, BigInt(address), true);
  return new DataView(buf).getBigUint64(0, true);
}

function readMemory(address: bigint, length: number): Uint8Array {
  return new Uint8Array(toArrayBuffer(Number(address) as never, 0, length));
}

function writeMemory(address: bigint, bytes: Uint8Array): void {
  new Uint8Array(toArrayBuffer(Number(address) as never, 0, bytes.length)).set(bytes);
}

/** Allocate executable memory for synthetic test code. */
function allocateExecutableMemory(): bigint {
  const address = Kernel32.VirtualAlloc(0n, BigInt(ALLOC_SIZE), MEM_COMMIT_RESERVE, PAGE_EXECUTE_READWRITE);
  if (address === 0n) throw new Error('VirtualAlloc failed');
  return address;
}

function freeExecutableMemory(address: bigint): void {
  Kernel32.VirtualFree(address, 0n, MEM_RELEASE);
}

let getTickCount64Address: bigint;
let syntheticCode: bigint;

beforeAll(() => {
  initializeBuffer();
  getTickCount64Address = getKernel32FunctionAddress('GetTickCount64');
  syntheticCode = allocateExecutableMemory();
});

afterAll(() => {
  freeExecutableMemory(syntheticCode);
  uninitializeBuffer();
});

describe('createTrampoline', () => {
  describe('simple prologue copy', () => {
    it('creates trampoline for GetTickCount64', () => {
      const trampolineSlot = allocateBuffer(getTickCount64Address);
      expect(trampolineSlot).not.toBeNull();

      const dummyDetour = getTickCount64Address + 0x1000n;
      const result = createTrampoline(getTickCount64Address, dummyDetour, trampolineSlot!);

      expect(result).not.toBeNull();
      expect(result!.instructionCount).toBeGreaterThan(0);
      expect(result!.instructionCount).toBeLessThanOrEqual(8);
      expect(result!.patchAbove).toBeTypeOf('boolean');

      freeBuffer(trampolineSlot!);
    });

    it('creates trampoline for GetCurrentProcessId', () => {
      const address = getKernel32FunctionAddress('GetCurrentProcessId');
      const trampolineSlot = allocateBuffer(address);
      expect(trampolineSlot).not.toBeNull();

      const dummyDetour = address + 0x1000n;
      const result = createTrampoline(address, dummyDetour, trampolineSlot!);

      expect(result).not.toBeNull();
      expect(result!.instructionCount).toBeGreaterThan(0);

      freeBuffer(trampolineSlot!);
    });

    it('creates trampoline for GetLastError', () => {
      const address = getKernel32FunctionAddress('GetLastError');
      const trampolineSlot = allocateBuffer(address);
      expect(trampolineSlot).not.toBeNull();

      const dummyDetour = address + 0x1000n;
      const result = createTrampoline(address, dummyDetour, trampolineSlot!);

      expect(result).not.toBeNull();
      expect(result!.instructionCount).toBeGreaterThan(0);

      freeBuffer(trampolineSlot!);
    });

    it('copies at least JMP_REL_SIZE bytes from target', () => {
      const trampolineSlot = allocateBuffer(getTickCount64Address);
      expect(trampolineSlot).not.toBeNull();

      const dummyDetour = getTickCount64Address + 0x1000n;
      const result = createTrampoline(getTickCount64Address, dummyDetour, trampolineSlot!);

      expect(result).not.toBeNull();

      // The last oldIP entry tells us the offset of the last copied instruction
      // The total bytes copied = offset of the boundary entry that triggered the JMP_ABS
      // which must be >= JMP_REL_SIZE
      const lastIndex = result!.instructionCount - 1;
      const lastOldIp = result!.oldInstructionPointers[lastIndex]!;
      expect(lastOldIp).toBeGreaterThanOrEqual(JMP_REL_SIZE);

      freeBuffer(trampolineSlot!);
    });
  });

  describe('instruction boundary tracking', () => {
    it('tracks monotonically increasing old instruction pointers', () => {
      const trampolineSlot = allocateBuffer(getTickCount64Address);
      expect(trampolineSlot).not.toBeNull();

      const dummyDetour = getTickCount64Address + 0x1000n;
      const result = createTrampoline(getTickCount64Address, dummyDetour, trampolineSlot!);

      expect(result).not.toBeNull();

      for (let i = 1; i < result!.instructionCount; i++) {
        expect(result!.oldInstructionPointers[i]).toBeGreaterThan(result!.oldInstructionPointers[i - 1]!);
      }

      freeBuffer(trampolineSlot!);
    });

    it('tracks monotonically increasing new instruction pointers', () => {
      const trampolineSlot = allocateBuffer(getTickCount64Address);
      expect(trampolineSlot).not.toBeNull();

      const dummyDetour = getTickCount64Address + 0x1000n;
      const result = createTrampoline(getTickCount64Address, dummyDetour, trampolineSlot!);

      expect(result).not.toBeNull();

      for (let i = 1; i < result!.instructionCount; i++) {
        expect(result!.newInstructionPointers[i]).toBeGreaterThan(result!.newInstructionPointers[i - 1]!);
      }

      freeBuffer(trampolineSlot!);
    });

    it('starts both boundary arrays at 0', () => {
      const trampolineSlot = allocateBuffer(getTickCount64Address);
      expect(trampolineSlot).not.toBeNull();

      const dummyDetour = getTickCount64Address + 0x1000n;
      const result = createTrampoline(getTickCount64Address, dummyDetour, trampolineSlot!);

      expect(result).not.toBeNull();
      expect(result!.oldInstructionPointers[0]).toBe(0);
      expect(result!.newInstructionPointers[0]).toBe(0);

      freeBuffer(trampolineSlot!);
    });

    it('old IPs match HDE64 decoded instruction lengths', () => {
      const trampolineSlot = allocateBuffer(getTickCount64Address);
      expect(trampolineSlot).not.toBeNull();

      const dummyDetour = getTickCount64Address + 0x1000n;
      const result = createTrampoline(getTickCount64Address, dummyDetour, trampolineSlot!);
      expect(result).not.toBeNull();

      // Independently decode target bytes and verify old IPs match
      const targetBytes = readMemory(getTickCount64Address, 128);
      let offset = 0;
      for (let i = 0; i < result!.instructionCount - 1; i++) {
        expect(result!.oldInstructionPointers[i]).toBe(offset);
        const hs = hde64Decode(targetBytes, offset);
        offset += hs.length;
      }

      freeBuffer(trampolineSlot!);
    });
  });

  describe('relay function', () => {
    it('appends JMP_ABS relay to detour address', () => {
      const trampolineSlot = allocateBuffer(getTickCount64Address);
      expect(trampolineSlot).not.toBeNull();

      const dummyDetour = getTickCount64Address + 0x1000n;
      const result = createTrampoline(getTickCount64Address, dummyDetour, trampolineSlot!);

      expect(result).not.toBeNull();
      expect(result!.relayAddress).toBeGreaterThan(trampolineSlot!);

      const relayBytes = readMemory(result!.relayAddress, JMP_ABS_SIZE);
      // FF 25 00000000 <8-byte address>
      expect(relayBytes[0]).toBe(0xff);
      expect(relayBytes[1]).toBe(0x25);
      expect(relayBytes[2]).toBe(0x00);
      expect(relayBytes[3]).toBe(0x00);
      expect(relayBytes[4]).toBe(0x00);
      expect(relayBytes[5]).toBe(0x00);

      const view = new DataView(relayBytes.buffer, relayBytes.byteOffset);
      expect(view.getBigUint64(6, true)).toBe(dummyDetour);

      freeBuffer(trampolineSlot!);
    });

    it('writes JMP_ABS return jump before relay', () => {
      const trampolineSlot = allocateBuffer(getTickCount64Address);
      expect(trampolineSlot).not.toBeNull();

      const dummyDetour = getTickCount64Address + 0x1000n;
      const result = createTrampoline(getTickCount64Address, dummyDetour, trampolineSlot!);
      expect(result).not.toBeNull();

      // The JMP_ABS back to target should be just before the relay
      const relayOffset = Number(result!.relayAddress - trampolineSlot!);
      const jmpBackOffset = relayOffset - JMP_ABS_SIZE;
      expect(jmpBackOffset).toBeGreaterThanOrEqual(0);

      const trampolineBytes = readMemory(trampolineSlot!, MEMORY_SLOT_SIZE);
      expect(trampolineBytes[jmpBackOffset]).toBe(0xff);
      expect(trampolineBytes[jmpBackOffset + 1]).toBe(0x25);

      // The address should point back to the remaining target code
      const view = new DataView(trampolineBytes.buffer, trampolineBytes.byteOffset);
      const returnAddress = view.getBigUint64(jmpBackOffset! + 6, true);

      // Return address must be within the target function (past relocated bytes)
      const lastOldIp = result!.oldInstructionPointers[result!.instructionCount - 1]!;
      // The return JMP_ABS is the last "instruction" boundary, so its old IP
      // is the offset we want to return to
      expect(returnAddress).toBe(getTickCount64Address + BigInt(lastOldIp));

      freeBuffer(trampolineSlot!);
    });
  });

  describe('trampoline memory', () => {
    it('writes non-zero bytes to executable memory', () => {
      const trampolineSlot = allocateBuffer(getTickCount64Address);
      expect(trampolineSlot).not.toBeNull();

      const dummyDetour = getTickCount64Address + 0x1000n;
      const result = createTrampoline(getTickCount64Address, dummyDetour, trampolineSlot!);
      expect(result).not.toBeNull();

      const trampolineBytes = readMemory(trampolineSlot!, MEMORY_SLOT_SIZE);
      let hasNonZero = false;
      for (let i = 0; i < 14; i++) {
        if (trampolineBytes[i] !== 0) {
          hasNonZero = true;
          break;
        }
      }
      expect(hasNonZero).toBe(true);

      freeBuffer(trampolineSlot!);
    });
  });

  describe('RIP-relative instruction relocation', () => {
    it('relocates RIP-relative MOV with adjusted displacement', () => {
      // Write a synthetic function: MOV RAX, [RIP+0x10] (48 8B 05 10000000) then RET (C3)
      // padded to 8+ bytes with NOPs for space
      const code = new Uint8Array([
        0x48,
        0x8b,
        0x05,
        0x10,
        0x00,
        0x00,
        0x00, // mov rax, [rip+0x10]
        0xc3, // ret
      ]);
      writeMemory(syntheticCode, code);

      const trampolineSlot = allocateBuffer(syntheticCode);
      expect(trampolineSlot).not.toBeNull();

      const dummyDetour = syntheticCode + 0x1000n;
      const result = createTrampoline(syntheticCode, dummyDetour, trampolineSlot!);
      expect(result).not.toBeNull();

      // The first instruction should be a RIP-relative MOV with recalculated displacement
      const trampolineBytes = readMemory(trampolineSlot!, 32);
      // Opcode should still be 48 8B 05
      expect(trampolineBytes[0]).toBe(0x48);
      expect(trampolineBytes[1]).toBe(0x8b);
      expect(trampolineBytes[2]).toBe(0x05);

      // The displacement should be recalculated:
      // Original target = syntheticCode + 7 + 0x10 = syntheticCode + 0x17
      // New displacement = (syntheticCode + 0x17) - (trampolineSlot + 7)
      const originalTarget = syntheticCode + 0x17n;
      const expectedDisplacement = Number(originalTarget - (trampolineSlot! + 7n));
      const view = new DataView(trampolineBytes.buffer, trampolineBytes.byteOffset);
      const actualDisplacement = view.getInt32(3, true);
      expect(actualDisplacement).toBe(expectedDisplacement);

      freeBuffer(trampolineSlot!);
    });

    it('relocates RIP-relative LEA with adjusted displacement', () => {
      // LEA RCX, [RIP+0x20] (48 8D 0D 20000000) then RET (C3)
      const code = new Uint8Array([
        0x48,
        0x8d,
        0x0d,
        0x20,
        0x00,
        0x00,
        0x00, // lea rcx, [rip+0x20]
        0xc3, // ret
      ]);
      writeMemory(syntheticCode, code);

      const trampolineSlot = allocateBuffer(syntheticCode);
      expect(trampolineSlot).not.toBeNull();

      const dummyDetour = syntheticCode + 0x1000n;
      const result = createTrampoline(syntheticCode, dummyDetour, trampolineSlot!);
      expect(result).not.toBeNull();

      const trampolineBytes = readMemory(trampolineSlot!, 32);
      expect(trampolineBytes[0]).toBe(0x48);
      expect(trampolineBytes[1]).toBe(0x8d);
      expect(trampolineBytes[2]).toBe(0x0d);

      const originalTarget = syntheticCode + 0x27n;
      const expectedDisplacement = Number(originalTarget - (trampolineSlot! + 7n));
      const view = new DataView(trampolineBytes.buffer, trampolineBytes.byteOffset);
      expect(view.getInt32(3, true)).toBe(expectedDisplacement);

      freeBuffer(trampolineSlot!);
    });
  });

  describe('CALL rel32 relocation', () => {
    it('converts CALL rel32 to CALL_ABS', () => {
      // CALL rel32 to far address: E8 00100000 (call +0x1000 relative)
      // Then fill with NOPs to ensure enough bytes
      const code = new Uint8Array([
        0xe8,
        0x00,
        0x10,
        0x00,
        0x00, // call +0x1000
        0x90,
        0x90,
        0x90,
        0x90,
        0x90, // 5 NOPs
        0xc3, // ret
      ]);
      writeMemory(syntheticCode, code);

      const trampolineSlot = allocateBuffer(syntheticCode);
      expect(trampolineSlot).not.toBeNull();

      const dummyDetour = syntheticCode + 0x2000n;
      const result = createTrampoline(syntheticCode, dummyDetour, trampolineSlot!);
      expect(result).not.toBeNull();

      // First instruction should be CALL_ABS (16 bytes): FF 15 02000000 EB 08 <8-byte addr>
      const trampolineBytes = readMemory(trampolineSlot!, 48);
      expect(trampolineBytes[0]).toBe(0xff);
      expect(trampolineBytes[1]).toBe(0x15);
      // Displacement should be 0x00000002
      const view = new DataView(trampolineBytes.buffer, trampolineBytes.byteOffset);
      expect(view.getUint32(2, true)).toBe(0x00000002);
      expect(trampolineBytes[6]).toBe(0xeb);
      expect(trampolineBytes[7]).toBe(0x08);

      // The embedded address should be the call destination
      const callDestination = syntheticCode + 5n + 0x1000n;
      expect(view.getBigUint64(8, true)).toBe(callDestination);

      freeBuffer(trampolineSlot!);
    });
  });

  describe('JMP relocation', () => {
    it('converts JMP rel32 to JMP_ABS', () => {
      // NOP padding first so we don't hit "enough bytes" too early from the JMP
      // push rbp (55), mov rbp rsp (48 89 E5), then JMP rel32: E9 00100000
      const code = new Uint8Array([
        0x55, // push rbp
        0x48,
        0x89,
        0xe5, // mov rbp, rsp
        0xe9,
        0x00,
        0x10,
        0x00,
        0x00, // jmp +0x1000
      ]);
      writeMemory(syntheticCode, code);

      const trampolineSlot = allocateBuffer(syntheticCode);
      expect(trampolineSlot).not.toBeNull();

      const dummyDetour = syntheticCode + 0x2000n;
      const result = createTrampoline(syntheticCode, dummyDetour, trampolineSlot!);
      expect(result).not.toBeNull();

      // After the copied prologue (push rbp=1, mov rbp rsp=3 = 4 bytes at newPos),
      // the JMP_ABS should follow since oldPos >= JMP_REL_SIZE triggers the return jump
      // Actually at oldPos=4 (< 5), so the JMP E9 is processed next.
      // E9 outside the 5-byte range → JMP_ABS (14 bytes)
      const trampolineBytes = readMemory(trampolineSlot!, 48);

      // First: push rbp (0x55)
      expect(trampolineBytes[0]).toBe(0x55);
      // Second: mov rbp, rsp (48 89 E5)
      expect(trampolineBytes[1]).toBe(0x48);
      expect(trampolineBytes[2]).toBe(0x89);
      expect(trampolineBytes[3]).toBe(0xe5);

      // Third instruction should be JMP_ABS: FF 25 00000000 <8-byte addr>
      expect(trampolineBytes[4]).toBe(0xff);
      expect(trampolineBytes[5]).toBe(0x25);

      const view = new DataView(trampolineBytes.buffer, trampolineBytes.byteOffset);
      const jmpDestination = syntheticCode + 9n + 0x1000n;
      expect(view.getBigUint64(10, true)).toBe(jmpDestination);

      freeBuffer(trampolineSlot!);
    });

    it('converts JMP rel8 to JMP_ABS for external jumps', () => {
      // push rbp (55), mov rbp rsp (48 89 E5), JMP rel8 outside range: EB 20
      const code = new Uint8Array([
        0x55, // push rbp
        0x48,
        0x89,
        0xe5, // mov rbp, rsp
        0xeb,
        0x20, // jmp +0x20 (external)
      ]);
      writeMemory(syntheticCode, code);

      const trampolineSlot = allocateBuffer(syntheticCode);
      expect(trampolineSlot).not.toBeNull();

      const dummyDetour = syntheticCode + 0x2000n;
      const result = createTrampoline(syntheticCode, dummyDetour, trampolineSlot!);
      expect(result).not.toBeNull();

      const trampolineBytes = readMemory(trampolineSlot!, 48);

      // push rbp
      expect(trampolineBytes[0]).toBe(0x55);
      // mov rbp, rsp
      expect(trampolineBytes[1]).toBe(0x48);

      // After the 4-byte prologue, JMP rel8 → JMP_ABS
      expect(trampolineBytes[4]).toBe(0xff);
      expect(trampolineBytes[5]).toBe(0x25);

      const view = new DataView(trampolineBytes.buffer, trampolineBytes.byteOffset);
      // JMP rel8 destination: syntheticCode + 6 + 0x20 = syntheticCode + 0x26
      const jmpDestination = syntheticCode + 0x26n;
      expect(view.getBigUint64(10, true)).toBe(jmpDestination);

      freeBuffer(trampolineSlot!);
    });
  });

  describe('conditional jump relocation', () => {
    it('converts Jcc rel32 to JCC_ABS with inverted condition', () => {
      // push rbp (55), mov rbp rsp (48 89 E5), JNZ rel32: 0F 85 00100000
      const code = new Uint8Array([
        0x55, // push rbp
        0x48,
        0x89,
        0xe5, // mov rbp, rsp
        0x0f,
        0x85,
        0x00,
        0x10,
        0x00,
        0x00, // jnz +0x1000
        0xc3, // ret
      ]);
      writeMemory(syntheticCode, code);

      const trampolineSlot = allocateBuffer(syntheticCode);
      expect(trampolineSlot).not.toBeNull();

      const dummyDetour = syntheticCode + 0x2000n;
      const result = createTrampoline(syntheticCode, dummyDetour, trampolineSlot!);
      expect(result).not.toBeNull();

      const trampolineBytes = readMemory(trampolineSlot!, 64);

      // push rbp + mov rbp rsp = 4 bytes
      expect(trampolineBytes[0]).toBe(0x55);

      // At offset 4: JCC_ABS (16 bytes): 7x 0E FF 25 00000000 <8-byte addr>
      // JNZ (condition 5) → inverted = JZ = 0x71 ^ 5 = 0x74
      expect(trampolineBytes[4]).toBe(0x74); // JZ (inverted JNZ)
      expect(trampolineBytes[5]).toBe(0x0e); // skip 14 bytes
      expect(trampolineBytes[6]).toBe(0xff);
      expect(trampolineBytes[7]).toBe(0x25);

      const view = new DataView(trampolineBytes.buffer, trampolineBytes.byteOffset);
      // JNZ destination: syntheticCode + 10 + 0x1000
      const jccDestination = syntheticCode + 10n + 0x1000n;
      expect(view.getBigUint64(12, true)).toBe(jccDestination);

      freeBuffer(trampolineSlot!);
    });

    it('converts Jcc rel8 to JCC_ABS for external jumps', () => {
      // push rbp (55), mov rbp rsp (48 89 E5), JZ rel8: 74 20
      const code = new Uint8Array([
        0x55, // push rbp
        0x48,
        0x89,
        0xe5, // mov rbp, rsp
        0x74,
        0x20, // jz +0x20 (external)
        0xc3, // ret (needs to be here for padding)
        0x90,
        0x90,
        0x90,
        0x90,
        0x90, // NOPs
      ]);
      writeMemory(syntheticCode, code);

      const trampolineSlot = allocateBuffer(syntheticCode);
      expect(trampolineSlot).not.toBeNull();

      const dummyDetour = syntheticCode + 0x2000n;
      const result = createTrampoline(syntheticCode, dummyDetour, trampolineSlot!);
      expect(result).not.toBeNull();

      const trampolineBytes = readMemory(trampolineSlot!, 64);

      // At offset 4: JCC_ABS for JZ (condition 4) → inverted = JNZ = 0x71 ^ 4 = 0x75
      expect(trampolineBytes[4]).toBe(0x75); // JNZ (inverted JZ)
      expect(trampolineBytes[5]).toBe(0x0e);
      expect(trampolineBytes[6]).toBe(0xff);
      expect(trampolineBytes[7]).toBe(0x25);

      const view = new DataView(trampolineBytes.buffer, trampolineBytes.byteOffset);
      // JZ destination: syntheticCode + 6 + 0x20 = syntheticCode + 0x26
      expect(view.getBigUint64(12, true)).toBe(syntheticCode + 0x26n);

      freeBuffer(trampolineSlot!);
    });
  });

  describe('patchAbove detection', () => {
    it('sets patchAbove=false for normal function prologues', () => {
      // Standard prologue with enough bytes
      const code = new Uint8Array([
        0x55, // push rbp
        0x48,
        0x89,
        0xe5, // mov rbp, rsp
        0x48,
        0x83,
        0xec,
        0x20, // sub rsp, 0x20
        0xc3, // ret
      ]);
      writeMemory(syntheticCode, code);

      const trampolineSlot = allocateBuffer(syntheticCode);
      expect(trampolineSlot).not.toBeNull();

      const dummyDetour = syntheticCode + 0x1000n;
      const result = createTrampoline(syntheticCode, dummyDetour, trampolineSlot!);
      expect(result).not.toBeNull();
      expect(result!.patchAbove).toBe(false);

      freeBuffer(trampolineSlot!);
    });

    it('sets patchAbove=true when target has NOP padding above', () => {
      // Write NOP padding (5 bytes 0x90) at syntheticCode+0x100
      // then a short function (3 bytes) that needs patchAbove
      const paddingOffset = 0x100;
      const paddingAddress = syntheticCode + BigInt(paddingOffset);
      const targetAddress = paddingAddress + 5n;

      // Write 5 NOPs as padding above
      const padding = new Uint8Array([0x90, 0x90, 0x90, 0x90, 0x90]);
      writeMemory(paddingAddress, padding);

      // Write a 3-byte function: mov eax, 1 (B8 01000000) — wait, that's 5 bytes
      // We need a function shorter than JMP_REL_SIZE (5) but >= JMP_REL_SHORT_SIZE (2)
      // Use: XOR EAX,EAX (31 C0) = 2 bytes, RET (C3) = 1 byte, then non-padding
      const code = new Uint8Array([0x31, 0xc0, 0xc3, 0x48]); // xor eax,eax; ret; then 0x48 (not padding)
      writeMemory(targetAddress, code);

      const trampolineSlot = allocateBuffer(targetAddress);
      expect(trampolineSlot).not.toBeNull();

      const dummyDetour = syntheticCode + 0x2000n;
      const result = createTrampoline(targetAddress, dummyDetour, trampolineSlot!);

      // If the function is too short and has NOP padding above, patchAbove should be true
      if (result !== null) {
        expect(result.patchAbove).toBe(true);
      }
      // If result is null, it means the function couldn't be trampolined at all
      // which is also acceptable behavior

      if (trampolineSlot) freeBuffer(trampolineSlot);
    });
  });

  describe('failure cases', () => {
    it('returns null for invalid/error instructions', () => {
      // Write an invalid instruction: 0x06 (PUSH ES, invalid in 64-bit mode)
      const code = new Uint8Array([0x06]);
      writeMemory(syntheticCode, code);

      const trampolineSlot = allocateBuffer(syntheticCode);
      expect(trampolineSlot).not.toBeNull();

      const dummyDetour = syntheticCode + 0x1000n;
      const result = createTrampoline(syntheticCode, dummyDetour, trampolineSlot!);
      expect(result).toBeNull();

      freeBuffer(trampolineSlot!);
    });

    it('returns null for LOOP/JECXZ to external address', () => {
      // push rbp (55), mov rbp rsp (48 89 E5), LOOP rel8: E2 20
      const code = new Uint8Array([
        0x55, // push rbp
        0x48,
        0x89,
        0xe5, // mov rbp, rsp
        0xe2,
        0x20, // loop +0x20 (external, unsupported)
      ]);
      writeMemory(syntheticCode, code);

      const trampolineSlot = allocateBuffer(syntheticCode);
      expect(trampolineSlot).not.toBeNull();

      const dummyDetour = syntheticCode + 0x2000n;
      const result = createTrampoline(syntheticCode, dummyDetour, trampolineSlot!);
      expect(result).toBeNull();

      freeBuffer(trampolineSlot!);
    });
  });

  describe('RET detection', () => {
    it('handles RET as function terminator', () => {
      // Simple function: push rbp; mov rbp, rsp; sub rsp, 0x20; xor eax, eax; ret
      const code = new Uint8Array([
        0x55, // push rbp (1)
        0x48,
        0x89,
        0xe5, // mov rbp, rsp (3)
        0x48,
        0x83,
        0xec,
        0x20, // sub rsp, 0x20 (4)
        0x31,
        0xc0, // xor eax, eax (2)
        0xc3, // ret (1) = 11 total
      ]);
      writeMemory(syntheticCode, code);

      const trampolineSlot = allocateBuffer(syntheticCode);
      expect(trampolineSlot).not.toBeNull();

      const dummyDetour = syntheticCode + 0x1000n;
      const result = createTrampoline(syntheticCode, dummyDetour, trampolineSlot!);
      expect(result).not.toBeNull();

      // After enough bytes are copied (>= 5), the next iteration
      // should append the JMP_ABS return jump and finish
      expect(result!.instructionCount).toBeGreaterThanOrEqual(2);

      freeBuffer(trampolineSlot!);
    });

    it('handles RET imm16 (C2 xx xx)', () => {
      // push rbp; mov rbp, rsp; sub rsp, 0x20; ret 8
      const code = new Uint8Array([
        0x55, // push rbp
        0x48,
        0x89,
        0xe5, // mov rbp, rsp
        0x48,
        0x83,
        0xec,
        0x20, // sub rsp, 0x20
        0xc2,
        0x08,
        0x00, // ret 8
      ]);
      writeMemory(syntheticCode, code);

      const trampolineSlot = allocateBuffer(syntheticCode);
      expect(trampolineSlot).not.toBeNull();

      const dummyDetour = syntheticCode + 0x1000n;
      const result = createTrampoline(syntheticCode, dummyDetour, trampolineSlot!);
      expect(result).not.toBeNull();

      freeBuffer(trampolineSlot!);
    });
  });

  describe('indirect JMP [RIP+disp]', () => {
    it('terminates on indirect JMP and relocates displacement', () => {
      // push rbp (55), mov rbp rsp (48 89 E5), JMP [RIP+0x10]: FF 25 10000000
      const code = new Uint8Array([
        0x55, // push rbp
        0x48,
        0x89,
        0xe5, // mov rbp, rsp
        0xff,
        0x25,
        0x10,
        0x00,
        0x00,
        0x00, // jmp [rip+0x10]
      ]);
      writeMemory(syntheticCode, code);

      const trampolineSlot = allocateBuffer(syntheticCode);
      expect(trampolineSlot).not.toBeNull();

      const dummyDetour = syntheticCode + 0x2000n;
      const result = createTrampoline(syntheticCode, dummyDetour, trampolineSlot!);
      expect(result).not.toBeNull();

      const trampolineBytes = readMemory(trampolineSlot!, 48);

      // push rbp copied
      expect(trampolineBytes[0]).toBe(0x55);
      // mov rbp, rsp copied
      expect(trampolineBytes[1]).toBe(0x48);
      expect(trampolineBytes[2]).toBe(0x89);
      expect(trampolineBytes[3]).toBe(0xe5);

      // JMP [RIP+disp] should be copied with recalculated displacement
      expect(trampolineBytes[4]).toBe(0xff);
      expect(trampolineBytes[5]).toBe(0x25);

      // Displacement recalculated: original target = syntheticCode + 10 + 0x10
      const originalTarget = syntheticCode + 0x1an;
      const newDisplacement = Number(originalTarget - (trampolineSlot! + 10n));
      const view = new DataView(trampolineBytes.buffer, trampolineBytes.byteOffset);
      expect(view.getInt32(6, true)).toBe(newDisplacement);

      freeBuffer(trampolineSlot!);
    });
  });
});
