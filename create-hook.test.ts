import { ptr, toArrayBuffer } from 'bun:ffi';
import { afterEach, describe, expect, test } from 'bun:test';

import Kernel32 from 'bun-kernel32';

import { createHook, initialize, uninitialize } from './index.ts';
import { findHookEntry, getHooks, resetHooks, setIsInitialized } from './hook.ts';
import { Status } from './status.ts';
import { MAX_MEMORY_RANGE, MEMORY_SLOT_SIZE } from './types.ts';

const MEM_COMMIT_RESERVE = 0x00003000;
const MEM_RELEASE = 0x00008000;
const PAGE_EXECUTE_READWRITE = 0x40;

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

function allocateDetour(): bigint {
  const memory = Kernel32.VirtualAlloc(0n, 4096n, MEM_COMMIT_RESERVE, PAGE_EXECUTE_READWRITE);
  if (memory === 0n) throw new Error('VirtualAlloc failed for detour');
  // Write a simple RET so it's a valid function
  new Uint8Array(toArrayBuffer(Number(memory) as never, 0, 1))[0] = 0xc3;
  return memory;
}

afterEach(() => {
  uninitialize();
  resetHooks();
  setIsInitialized(false);
});

describe('createHook', () => {
  test('returns NotInitialized when not initialized', () => {
    const result = createHook(0n, 0n);
    expect(result.status).toBe(Status.NotInitialized);
    expect(result.original).toBeNull();
  });

  test('returns NotExecutable for non-executable target', () => {
    initialize();
    const result = createHook(0x1000n, 0x2000n);
    expect(result.status).toBe(Status.NotExecutable);
    expect(result.original).toBeNull();
  });

  test('returns NotExecutable for non-executable detour', () => {
    initialize();
    const target = getKernel32FunctionAddress('GetTickCount64');
    const result = createHook(target, 0x1000n);
    expect(result.status).toBe(Status.NotExecutable);
    expect(result.original).toBeNull();
  });

  test('creates hook for real kernel32 function', () => {
    initialize();
    const target = getKernel32FunctionAddress('GetTickCount64');
    const detour = allocateDetour();

    try {
      const result = createHook(target, detour);
      expect(result.status).toBe(Status.Ok);
      expect(result.original).not.toBeNull();

      // Trampoline should be within ±512MB of target
      const distance = result.original! > target ? result.original! - target : target - result.original!;
      expect(Number(distance)).toBeLessThanOrEqual(MAX_MEMORY_RANGE);

      // Trampoline address should be aligned to MEMORY_SLOT_SIZE
      expect(Number(result.original! % BigInt(MEMORY_SLOT_SIZE))).toBe(0);

      // Hook entry should exist in registry
      const entry = findHookEntry(target);
      expect(entry).not.toBeNull();
      expect(entry!.targetAddress).toBe(target);
      expect(entry!.detourAddress).not.toBe(0n);
      expect(entry!.trampolineAddress).toBe(result.original!);
      expect(entry!.isEnabled).toBe(false);
      expect(entry!.queueEnable).toBe(false);
      expect(entry!.backup.length).toBeGreaterThanOrEqual(5);
    } finally {
      Kernel32.VirtualFree(detour, 0n, MEM_RELEASE);
    }
  });

  test('returns AlreadyCreated for duplicate hook', () => {
    initialize();
    const target = getKernel32FunctionAddress('GetTickCount64');
    const detour = allocateDetour();

    try {
      const first = createHook(target, detour);
      expect(first.status).toBe(Status.Ok);

      const second = createHook(target, detour);
      expect(second.status).toBe(Status.AlreadyCreated);
      expect(second.original).toBeNull();
    } finally {
      Kernel32.VirtualFree(detour, 0n, MEM_RELEASE);
    }
  });

  test('can create multiple hooks for different targets', () => {
    initialize();
    const target1 = getKernel32FunctionAddress('GetTickCount64');
    const target2 = getKernel32FunctionAddress('GetCurrentProcessId');
    const detour = allocateDetour();

    try {
      const result1 = createHook(target1, detour);
      expect(result1.status).toBe(Status.Ok);

      const result2 = createHook(target2, detour);
      expect(result2.status).toBe(Status.Ok);

      expect(getHooks().length).toBe(2);
      expect(result1.original).not.toBe(result2.original);
    } finally {
      Kernel32.VirtualFree(detour, 0n, MEM_RELEASE);
    }
  });

  test('hook starts disabled', () => {
    initialize();
    const target = getKernel32FunctionAddress('GetTickCount64');
    const detour = allocateDetour();

    try {
      createHook(target, detour);
      const entry = findHookEntry(target);
      expect(entry!.isEnabled).toBe(false);
      expect(entry!.queueEnable).toBe(false);
    } finally {
      Kernel32.VirtualFree(detour, 0n, MEM_RELEASE);
    }
  });

  test('backup contains original target bytes', () => {
    initialize();
    const target = getKernel32FunctionAddress('GetTickCount64');

    // Read original bytes before hooking
    const originalBytes = new Uint8Array(toArrayBuffer(Number(target) as never, 0, 5)).slice();

    const detour = allocateDetour();

    try {
      createHook(target, detour);
      const entry = findHookEntry(target);

      for (let i = 0; i < 5; i++) {
        expect(entry!.backup[i]).toBe(originalBytes[i]);
      }
    } finally {
      Kernel32.VirtualFree(detour, 0n, MEM_RELEASE);
    }
  });

  test('uninitialize cleans up hooks created by createHook', () => {
    initialize();
    const target = getKernel32FunctionAddress('GetTickCount64');
    const detour = allocateDetour();

    try {
      const result = createHook(target, detour);
      expect(result.status).toBe(Status.Ok);
      expect(getHooks().length).toBe(1);

      uninitialize();
      expect(getHooks().length).toBe(0);
    } finally {
      Kernel32.VirtualFree(detour, 0n, MEM_RELEASE);
    }
  });
});
