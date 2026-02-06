import { ptr, toArrayBuffer } from 'bun:ffi';
import { afterEach, describe, expect, test } from 'bun:test';

import Kernel32 from 'bun-kernel32';

import { createHook, disableHook, enableHook, initialize, uninitialize } from './index.ts';
import { enableHookLowLevel, findHookEntry, getHooks, resetHooks, setIsInitialized } from './hook.ts';
import { Status } from './status.ts';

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

let detourMemory: bigint | null = null;

afterEach(() => {
  // Must disable hooks directly (without freeze) before freeing detour memory,
  // otherwise kernel32 functions remain patched with JMPs to freed memory → crash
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

describe('enableHook', () => {
  test('returns NotInitialized when not initialized', () => {
    expect(enableHook(0n)).toBe(Status.NotInitialized);
  });

  test('returns NotCreated for unknown target', () => {
    initialize();
    expect(enableHook(0xdeadbeefn)).toBe(Status.NotCreated);
  });

  test('enables a hook and patches target', () => {
    initialize();
    const target = getKernel32FunctionAddress('Beep');
    detourMemory = allocateDetour();

    const result = createHook(target, detourMemory);
    expect(result.status).toBe(Status.Ok);

    // Read original bytes before enabling
    const originalBytes = new Uint8Array(toArrayBuffer(Number(target) as never, 0, 5)).slice();

    const status = enableHook(target);
    expect(status).toBe(Status.Ok);

    // Verify hook entry is marked enabled
    const entry = findHookEntry(target);
    expect(entry!.isEnabled).toBe(true);
    expect(entry!.queueEnable).toBe(true);

    // Verify target was patched with JMP_REL (E9)
    const patchedBytes = new Uint8Array(toArrayBuffer(Number(target) as never, 0, 5));
    expect(patchedBytes[0]).toBe(0xe9);

    // First byte should have changed from original
    expect(patchedBytes[0]).not.toBe(originalBytes[0]);
  });

  test('returns Enabled if already enabled', () => {
    initialize();
    const target = getKernel32FunctionAddress('Beep');
    detourMemory = allocateDetour();

    createHook(target, detourMemory);
    enableHook(target);

    expect(enableHook(target)).toBe(Status.Enabled);
  });

  test('enables all hooks with null target', () => {
    initialize();
    const target1 = getKernel32FunctionAddress('Beep');
    const target2 = getKernel32FunctionAddress('GetLastError');
    detourMemory = allocateDetour();

    createHook(target1, detourMemory);
    createHook(target2, detourMemory);

    const status = enableHook(null);
    expect(status).toBe(Status.Ok);

    const hooks = getHooks();
    for (const hook of hooks) {
      expect(hook.isEnabled).toBe(true);
    }
  });

  test('null target returns Ok when no hooks exist', () => {
    initialize();
    expect(enableHook(null)).toBe(Status.Ok);
  });
});

describe('disableHook', () => {
  test('returns NotInitialized when not initialized', () => {
    expect(disableHook(0n)).toBe(Status.NotInitialized);
  });

  test('returns NotCreated for unknown target', () => {
    initialize();
    expect(disableHook(0xdeadbeefn)).toBe(Status.NotCreated);
  });

  test('returns Disabled if already disabled', () => {
    initialize();
    const target = getKernel32FunctionAddress('Beep');
    detourMemory = allocateDetour();

    createHook(target, detourMemory);
    expect(disableHook(target)).toBe(Status.Disabled);
  });

  test('disables an enabled hook and restores original bytes', () => {
    initialize();
    const target = getKernel32FunctionAddress('Beep');
    detourMemory = allocateDetour();

    // Read original bytes before any hooking
    const originalBytes = new Uint8Array(toArrayBuffer(Number(target) as never, 0, 5)).slice();

    createHook(target, detourMemory);
    enableHook(target);

    // Verify patched
    const patchedBytes = new Uint8Array(toArrayBuffer(Number(target) as never, 0, 5));
    expect(patchedBytes[0]).toBe(0xe9);

    const status = disableHook(target);
    expect(status).toBe(Status.Ok);

    // Verify hook entry is marked disabled
    const entry = findHookEntry(target);
    expect(entry!.isEnabled).toBe(false);
    expect(entry!.queueEnable).toBe(false);

    // Verify original bytes restored
    const restoredBytes = new Uint8Array(toArrayBuffer(Number(target) as never, 0, 5));
    for (let i = 0; i < 5; i++) {
      expect(restoredBytes[i]).toBe(originalBytes[i]);
    }
  });

  test('disables all hooks with null target', () => {
    initialize();
    const target1 = getKernel32FunctionAddress('Beep');
    const target2 = getKernel32FunctionAddress('GetLastError');
    detourMemory = allocateDetour();

    createHook(target1, detourMemory);
    createHook(target2, detourMemory);
    enableHook(null);

    const status = disableHook(null);
    expect(status).toBe(Status.Ok);

    const hooks = getHooks();
    for (const hook of hooks) {
      expect(hook.isEnabled).toBe(false);
    }
  });
});

describe('enable/disable cycle', () => {
  test('enable → disable → re-enable works correctly', () => {
    initialize();
    const target = getKernel32FunctionAddress('Beep');
    detourMemory = allocateDetour();

    const originalBytes = new Uint8Array(toArrayBuffer(Number(target) as never, 0, 5)).slice();

    createHook(target, detourMemory);

    // Enable
    expect(enableHook(target)).toBe(Status.Ok);
    expect(new Uint8Array(toArrayBuffer(Number(target) as never, 0, 1))[0]).toBe(0xe9);

    // Disable
    expect(disableHook(target)).toBe(Status.Ok);
    const restored = new Uint8Array(toArrayBuffer(Number(target) as never, 0, 5));
    for (let i = 0; i < 5; i++) {
      expect(restored[i]).toBe(originalBytes[i]);
    }

    // Re-enable
    expect(enableHook(target)).toBe(Status.Ok);
    expect(new Uint8Array(toArrayBuffer(Number(target) as never, 0, 1))[0]).toBe(0xe9);
  });

  test('enable individual then disable all', () => {
    initialize();
    const target1 = getKernel32FunctionAddress('Beep');
    const target2 = getKernel32FunctionAddress('GetLastError');
    detourMemory = allocateDetour();

    createHook(target1, detourMemory);
    createHook(target2, detourMemory);

    enableHook(target1);
    enableHook(target2);

    expect(findHookEntry(target1)!.isEnabled).toBe(true);
    expect(findHookEntry(target2)!.isEnabled).toBe(true);

    disableHook(null);

    expect(findHookEntry(target1)!.isEnabled).toBe(false);
    expect(findHookEntry(target2)!.isEnabled).toBe(false);
  });
});
