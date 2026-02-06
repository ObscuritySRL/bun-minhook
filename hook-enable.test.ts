import { toArrayBuffer } from 'bun:ffi';
import { afterAll, afterEach, beforeAll, describe, expect, test } from 'bun:test';

import Kernel32 from 'bun-kernel32';

import { enableHookLowLevel, resetHooks } from './hook.ts';
import { Status } from './status.ts';
import type { HookEntry } from './types.ts';
import { JMP_REL_SHORT_SIZE, JMP_REL_SIZE } from './types.ts';

const MEM_COMMIT_RESERVE = 0x00003000;
const MEM_RELEASE = 0x00008000;
const PAGE_EXECUTE_READWRITE = 0x40;
const ALLOC_SIZE = 4096;

let targetMemory = 0n;
let detourMemory = 0n;

beforeAll(() => {
  targetMemory = Kernel32.VirtualAlloc(0n, BigInt(ALLOC_SIZE), MEM_COMMIT_RESERVE, PAGE_EXECUTE_READWRITE);
  if (targetMemory === 0n) throw new Error('VirtualAlloc failed for target');
  detourMemory = Kernel32.VirtualAlloc(0n, BigInt(ALLOC_SIZE), MEM_COMMIT_RESERVE, PAGE_EXECUTE_READWRITE);
  if (detourMemory === 0n) throw new Error('VirtualAlloc failed for detour');
});

afterAll(() => {
  if (targetMemory !== 0n) Kernel32.VirtualFree(targetMemory, 0n, MEM_RELEASE);
  if (detourMemory !== 0n) Kernel32.VirtualFree(detourMemory, 0n, MEM_RELEASE);
  resetHooks();
});

function readBytes(address: bigint, length: number): Uint8Array {
  return new Uint8Array(toArrayBuffer(Number(address) as never, 0, length));
}

function writeBytes(address: bigint, bytes: number[]): void {
  const buffer = new Uint8Array(toArrayBuffer(Number(address) as never, 0, bytes.length));
  buffer.set(bytes);
}

function createHookEntry(overrides?: Partial<HookEntry>): HookEntry {
  return {
    backup: new Uint8Array(8),
    detourAddress: detourMemory,
    instructionCount: 0,
    isEnabled: false,
    newInstructionPointers: new Uint8Array(8),
    oldInstructionPointers: new Uint8Array(8),
    patchAbove: false,
    queueEnable: false,
    targetAddress: targetMemory,
    trampolineAddress: 0n,
    ...overrides,
  };
}

afterEach(() => {
  // Zero out target memory between tests
  const buf = new Uint8Array(toArrayBuffer(Number(targetMemory) as never, 0, 32));
  buf.fill(0);
});

describe('enableHookLowLevel', () => {
  describe('enable (normal)', () => {
    test('writes JMP_REL at target', () => {
      // Write known prologue bytes and save as backup
      const originalBytes = [0x48, 0x89, 0xe5, 0x55, 0x90]; // mov rbp,rsp; push rbp; nop
      writeBytes(targetMemory, originalBytes);

      const backup = new Uint8Array(8);
      backup.set(originalBytes);

      const hook = createHookEntry({ backup });
      const status = enableHookLowLevel(hook, true);

      expect(status).toBe(Status.Ok);

      // First byte should be E9 (JMP rel32)
      const patched = readBytes(targetMemory, JMP_REL_SIZE);
      expect(patched[0]).toBe(0xe9);

      // Verify relative offset: detourMemory - (targetMemory + 5)
      const expectedRel = Number(detourMemory - (targetMemory + BigInt(JMP_REL_SIZE)));
      const actualRel = patched[1]! | (patched[2]! << 8) | (patched[3]! << 16) | (patched[4]! << 24);
      expect(actualRel).toBe(expectedRel);
    });

    test('sets isEnabled and queueEnable to true', () => {
      const hook = createHookEntry({ backup: new Uint8Array(8) });
      enableHookLowLevel(hook, true);

      expect(hook.isEnabled).toBe(true);
      expect(hook.queueEnable).toBe(true);
    });
  });

  describe('disable (normal)', () => {
    test('restores backup bytes', () => {
      const originalBytes = [0x48, 0x89, 0xe5, 0x55, 0x90];
      writeBytes(targetMemory, originalBytes);

      const backup = new Uint8Array(8);
      backup.set(originalBytes);

      const hook = createHookEntry({ backup, isEnabled: true, queueEnable: true });

      // Enable first
      enableHookLowLevel(hook, true);
      const patched = readBytes(targetMemory, 1);
      expect(patched[0]).toBe(0xe9); // Sanity: it was patched

      // Disable
      const status = enableHookLowLevel(hook, false);
      expect(status).toBe(Status.Ok);

      // Should be restored
      const restored = readBytes(targetMemory, JMP_REL_SIZE);
      for (let i = 0; i < JMP_REL_SIZE; i++) {
        expect(restored[i]).toBe(originalBytes[i]);
      }
    });

    test('sets isEnabled and queueEnable to false', () => {
      const hook = createHookEntry({
        backup: new Uint8Array(8),
        isEnabled: true,
        queueEnable: true,
      });
      enableHookLowLevel(hook, false);

      expect(hook.isEnabled).toBe(false);
      expect(hook.queueEnable).toBe(false);
    });
  });

  describe('patchAbove', () => {
    test('writes JMP_REL 5 bytes before target and JMP_REL_SHORT at target', () => {
      // Place target at offset 8 within our memory to leave room for patchAbove area
      const patchAboveTarget = targetMemory + 8n;

      // Write known bytes at patchAbove area (5 bytes before) + target (2 bytes)
      const totalSize = JMP_REL_SIZE + JMP_REL_SHORT_SIZE; // 7 bytes
      const originalBytes = [0x90, 0x90, 0x90, 0x90, 0x90, 0x55, 0x90]; // 5 nops + push rbp + nop
      writeBytes(patchAboveTarget - BigInt(JMP_REL_SIZE), originalBytes);

      const backup = new Uint8Array(8);
      backup.set(originalBytes);

      const hook = createHookEntry({
        backup,
        patchAbove: true,
        targetAddress: patchAboveTarget,
      });

      const status = enableHookLowLevel(hook, true);
      expect(status).toBe(Status.Ok);

      // Read patch area: starts 5 bytes before target
      const patchStart = patchAboveTarget - BigInt(JMP_REL_SIZE);
      const patched = readBytes(patchStart, totalSize);

      // First 5 bytes: E9 <rel32>
      expect(patched[0]).toBe(0xe9);

      // Next 2 bytes at target: EB F9 (short jump back -7)
      expect(patched[JMP_REL_SIZE]).toBe(0xeb);
      expect(patched[JMP_REL_SIZE + 1]).toBe(0xf9);
    });

    test('restores all 7 backup bytes on disable', () => {
      const patchAboveTarget = targetMemory + 8n;
      const originalBytes = [0x90, 0x90, 0x90, 0x90, 0x90, 0x55, 0x90];
      writeBytes(patchAboveTarget - BigInt(JMP_REL_SIZE), originalBytes);

      const backup = new Uint8Array(8);
      backup.set(originalBytes);

      const hook = createHookEntry({
        backup,
        isEnabled: true,
        patchAbove: true,
        queueEnable: true,
        targetAddress: patchAboveTarget,
      });

      enableHookLowLevel(hook, true);
      enableHookLowLevel(hook, false);

      const restored = readBytes(patchAboveTarget - BigInt(JMP_REL_SIZE), JMP_REL_SIZE + JMP_REL_SHORT_SIZE);
      for (let i = 0; i < originalBytes.length; i++) {
        expect(restored[i]).toBe(originalBytes[i]);
      }
    });
  });

  describe('memory protection', () => {
    test('returns MemoryProtect for invalid address', () => {
      const hook = createHookEntry({
        backup: new Uint8Array(8),
        targetAddress: 0n, // Invalid address
      });

      const status = enableHookLowLevel(hook, true);
      expect(status).toBe(Status.MemoryProtect);
    });
  });

  describe('enable/disable cycle', () => {
    test('can enable then disable then re-enable', () => {
      const originalBytes = [0x48, 0x83, 0xec, 0x28, 0x90]; // sub rsp,0x28; nop
      writeBytes(targetMemory, originalBytes);

      const backup = new Uint8Array(8);
      backup.set(originalBytes);

      const hook = createHookEntry({ backup });

      // Enable
      expect(enableHookLowLevel(hook, true)).toBe(Status.Ok);
      expect(readBytes(targetMemory, 1)[0]).toBe(0xe9);
      expect(hook.isEnabled).toBe(true);

      // Disable
      expect(enableHookLowLevel(hook, false)).toBe(Status.Ok);
      const restored = readBytes(targetMemory, JMP_REL_SIZE);
      for (let i = 0; i < JMP_REL_SIZE; i++) {
        expect(restored[i]).toBe(originalBytes[i]);
      }
      expect(hook.isEnabled).toBe(false);

      // Re-enable
      expect(enableHookLowLevel(hook, true)).toBe(Status.Ok);
      expect(readBytes(targetMemory, 1)[0]).toBe(0xe9);
      expect(hook.isEnabled).toBe(true);
    });
  });
});
