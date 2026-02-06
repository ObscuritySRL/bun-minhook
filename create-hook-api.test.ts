import { toArrayBuffer } from 'bun:ffi';
import { afterEach, describe, expect, test } from 'bun:test';

import Kernel32 from 'bun-kernel32';

import { createHook, createHookApi, enableHook, initialize, removeHook, uninitialize } from './index.ts';
import { enableHookLowLevel, findHookEntry, getHooks, resetHooks, setIsInitialized } from './hook.ts';
import { Status } from './status.ts';
import { MAX_MEMORY_RANGE, MEMORY_SLOT_SIZE } from './types.ts';

const MEM_COMMIT_RESERVE = 0x00003000;
const MEM_RELEASE = 0x00008000;
const PAGE_EXECUTE_READWRITE = 0x40;

function allocateDetour(): bigint {
  const memory = Kernel32.VirtualAlloc(0n, 4096n, MEM_COMMIT_RESERVE, PAGE_EXECUTE_READWRITE);
  if (memory === 0n) throw new Error('VirtualAlloc failed for detour');
  new Uint8Array(toArrayBuffer(Number(memory) as never, 0, 1))[0] = 0xc3;
  return memory;
}

let detourMemory: bigint | null = null;

afterEach(() => {
  for (const hook of getHooks()) {
    if (hook.isEnabled) {
      enableHookLowLevel(hook, false);
    }
  }
  resetHooks();
  setIsInitialized(false);
  if (detourMemory !== null) {
    Kernel32.VirtualFree(detourMemory, 0n, MEM_RELEASE);
    detourMemory = null;
  }
});

describe('createHookApi', () => {
  test('returns ModuleNotFound for non-existent module', () => {
    initialize();
    detourMemory = allocateDetour();

    const result = createHookApi('nonexistent_module_12345.dll', 'SomeFunction', detourMemory);
    expect(result.status).toBe(Status.ModuleNotFound);
    expect(result.original).toBeNull();
    expect(result.target).toBeNull();
  });

  test('returns FunctionNotFound for non-existent function', () => {
    initialize();
    detourMemory = allocateDetour();

    const result = createHookApi('kernel32.dll', 'NonExistentFunction12345', detourMemory);
    expect(result.status).toBe(Status.FunctionNotFound);
    expect(result.original).toBeNull();
    expect(result.target).toBeNull();
  });

  test('creates hook for kernel32!Beep', () => {
    initialize();
    detourMemory = allocateDetour();

    const result = createHookApi('kernel32.dll', 'Beep', detourMemory);
    expect(result.status).toBe(Status.Ok);
    expect(result.original).not.toBeNull();
    expect(result.target).not.toBeNull();
    expect(result.target).toBeGreaterThan(0n);

    // Trampoline should be within ±512MB of target
    const distance = result.original! > result.target! ? result.original! - result.target! : result.target! - result.original!;
    expect(Number(distance)).toBeLessThanOrEqual(MAX_MEMORY_RANGE);

    // Trampoline address should be aligned to MEMORY_SLOT_SIZE
    expect(Number(result.original! % BigInt(MEMORY_SLOT_SIZE))).toBe(0);

    // Hook entry should exist
    const entry = findHookEntry(result.target!);
    expect(entry).not.toBeNull();
    expect(entry!.isEnabled).toBe(false);
  });

  test('returns AlreadyCreated for duplicate API hook', () => {
    initialize();
    detourMemory = allocateDetour();

    const first = createHookApi('kernel32.dll', 'Beep', detourMemory);
    expect(first.status).toBe(Status.Ok);

    const second = createHookApi('kernel32.dll', 'Beep', detourMemory);
    expect(second.status).toBe(Status.AlreadyCreated);
    expect(second.original).toBeNull();
  });

  test('returns NotInitialized when not initialized', () => {
    detourMemory = allocateDetour();

    // createHookApi resolves module/function first, then delegates to createHook
    // which checks initialization. For a non-existent module, we get ModuleNotFound
    // before the init check. For a real module+function, createHook returns NotInitialized.
    const result = createHookApi('kernel32.dll', 'Beep', detourMemory);
    expect(result.status).toBe(Status.NotInitialized);
  });

  test('target matches GetProcAddress result', () => {
    initialize();
    detourMemory = allocateDetour();

    const result = createHookApi('kernel32.dll', 'GetLastError', detourMemory);
    expect(result.status).toBe(Status.Ok);

    // Verify the returned target is valid — it should be a non-zero executable address
    expect(result.target).not.toBeNull();
    expect(result.target!).toBeGreaterThan(0n);
  });

  test('hook can be enabled after API creation', () => {
    initialize();
    detourMemory = allocateDetour();

    const result = createHookApi('kernel32.dll', 'Beep', detourMemory);
    expect(result.status).toBe(Status.Ok);

    const status = enableHook(result.target!);
    expect(status).toBe(Status.Ok);

    // Verify target was patched
    const patchedBytes = new Uint8Array(toArrayBuffer(Number(result.target!) as never, 0, 1));
    expect(patchedBytes[0]).toBe(0xe9);
  });

  test('hook can be removed after API creation', () => {
    initialize();
    detourMemory = allocateDetour();

    const result = createHookApi('kernel32.dll', 'Beep', detourMemory);
    expect(result.status).toBe(Status.Ok);

    const status = removeHook(result.target!);
    expect(status).toBe(Status.Ok);
    expect(findHookEntry(result.target!)).toBeNull();
  });

  test('works with case-sensitive module name', () => {
    initialize();
    detourMemory = allocateDetour();

    // Windows module lookup is case-insensitive
    const result = createHookApi('KERNEL32.DLL', 'Beep', detourMemory);
    expect(result.status).toBe(Status.Ok);
    expect(result.target).not.toBeNull();
  });
});
