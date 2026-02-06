import { ptr, toArrayBuffer } from 'bun:ffi';
import { afterEach, describe, expect, test } from 'bun:test';

import Kernel32 from 'bun-kernel32';

import { applyQueued, createHook, enableHook, initialize, queueDisableHook, queueEnableHook, uninitialize } from './index.ts';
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

describe('queueEnableHook', () => {
  test('returns NotInitialized when not initialized', () => {
    expect(queueEnableHook(0n)).toBe(Status.NotInitialized);
    expect(queueEnableHook(null)).toBe(Status.NotInitialized);
  });

  test('returns NotCreated for unknown target', () => {
    initialize();
    expect(queueEnableHook(0xdeadbeefn)).toBe(Status.NotCreated);
  });

  test('sets queueEnable flag on single hook', () => {
    initialize();
    const target = getKernel32FunctionAddress('Beep');
    detourMemory = allocateDetour();

    createHook(target, detourMemory);
    const entry = findHookEntry(target)!;
    expect(entry.queueEnable).toBe(false);

    expect(queueEnableHook(target)).toBe(Status.Ok);
    expect(entry.queueEnable).toBe(true);
  });

  test('sets queueEnable on all hooks with null target', () => {
    initialize();
    const target1 = getKernel32FunctionAddress('Beep');
    const target2 = getKernel32FunctionAddress('GetLastError');
    detourMemory = allocateDetour();

    createHook(target1, detourMemory);
    createHook(target2, detourMemory);

    expect(queueEnableHook(null)).toBe(Status.Ok);

    for (const hook of getHooks()) {
      expect(hook.queueEnable).toBe(true);
    }
  });
});

describe('queueDisableHook', () => {
  test('returns NotInitialized when not initialized', () => {
    expect(queueDisableHook(0n)).toBe(Status.NotInitialized);
    expect(queueDisableHook(null)).toBe(Status.NotInitialized);
  });

  test('returns NotCreated for unknown target', () => {
    initialize();
    expect(queueDisableHook(0xdeadbeefn)).toBe(Status.NotCreated);
  });

  test('clears queueEnable flag on single hook', () => {
    initialize();
    const target = getKernel32FunctionAddress('Beep');
    detourMemory = allocateDetour();

    createHook(target, detourMemory);
    enableHook(target);

    const entry = findHookEntry(target)!;
    expect(entry.queueEnable).toBe(true);

    expect(queueDisableHook(target)).toBe(Status.Ok);
    expect(entry.queueEnable).toBe(false);
  });

  test('clears queueEnable on all hooks with null target', () => {
    initialize();
    const target1 = getKernel32FunctionAddress('Beep');
    const target2 = getKernel32FunctionAddress('GetLastError');
    detourMemory = allocateDetour();

    createHook(target1, detourMemory);
    createHook(target2, detourMemory);
    enableHook(null);

    expect(queueDisableHook(null)).toBe(Status.Ok);

    for (const hook of getHooks()) {
      expect(hook.queueEnable).toBe(false);
    }
  });
});

describe('applyQueued', () => {
  test('returns NotInitialized when not initialized', () => {
    expect(applyQueued()).toBe(Status.NotInitialized);
  });

  test('returns Ok when no hooks exist', () => {
    initialize();
    expect(applyQueued()).toBe(Status.Ok);
  });

  test('returns Ok when no hooks need changes', () => {
    initialize();
    const target = getKernel32FunctionAddress('Beep');
    detourMemory = allocateDetour();

    createHook(target, detourMemory);
    // isEnabled=false, queueEnable=false — no change needed
    expect(applyQueued()).toBe(Status.Ok);
    expect(findHookEntry(target)!.isEnabled).toBe(false);
  });

  test('enables a single queued hook', () => {
    initialize();
    const target = getKernel32FunctionAddress('Beep');
    detourMemory = allocateDetour();

    createHook(target, detourMemory);
    queueEnableHook(target);

    const status = applyQueued();
    expect(status).toBe(Status.Ok);

    const entry = findHookEntry(target)!;
    expect(entry.isEnabled).toBe(true);
    expect(entry.queueEnable).toBe(true);

    // Verify target was patched
    const patchedBytes = new Uint8Array(toArrayBuffer(Number(target) as never, 0, 1));
    expect(patchedBytes[0]).toBe(0xe9);
  });

  test('disables a single queued hook', () => {
    initialize();
    const target = getKernel32FunctionAddress('Beep');
    detourMemory = allocateDetour();

    createHook(target, detourMemory);
    enableHook(target);

    const originalPatched = new Uint8Array(toArrayBuffer(Number(target) as never, 0, 1))[0];
    expect(originalPatched).toBe(0xe9);

    queueDisableHook(target);
    const status = applyQueued();
    expect(status).toBe(Status.Ok);

    const entry = findHookEntry(target)!;
    expect(entry.isEnabled).toBe(false);
    expect(entry.queueEnable).toBe(false);

    // Verify target was restored (not E9)
    const restoredBytes = new Uint8Array(toArrayBuffer(Number(target) as never, 0, 1));
    expect(restoredBytes[0]).not.toBe(0xe9);
  });

  test('applies batch enable on multiple hooks atomically', () => {
    initialize();
    const target1 = getKernel32FunctionAddress('Beep');
    const target2 = getKernel32FunctionAddress('GetLastError');
    detourMemory = allocateDetour();

    createHook(target1, detourMemory);
    createHook(target2, detourMemory);

    queueEnableHook(null);
    const status = applyQueued();
    expect(status).toBe(Status.Ok);

    for (const hook of getHooks()) {
      expect(hook.isEnabled).toBe(true);
    }

    // Both targets should be patched
    expect(new Uint8Array(toArrayBuffer(Number(target1) as never, 0, 1))[0]).toBe(0xe9);
    expect(new Uint8Array(toArrayBuffer(Number(target2) as never, 0, 1))[0]).toBe(0xe9);
  });

  test('applies mixed enable/disable atomically', () => {
    initialize();
    const target1 = getKernel32FunctionAddress('Beep');
    const target2 = getKernel32FunctionAddress('GetLastError');
    detourMemory = allocateDetour();

    createHook(target1, detourMemory);
    createHook(target2, detourMemory);

    // Enable target1, leave target2 disabled
    enableHook(target1);

    // Queue: disable target1, enable target2
    queueDisableHook(target1);
    queueEnableHook(target2);

    const status = applyQueued();
    expect(status).toBe(Status.Ok);

    expect(findHookEntry(target1)!.isEnabled).toBe(false);
    expect(findHookEntry(target2)!.isEnabled).toBe(true);

    // target1 should be restored, target2 should be patched
    expect(new Uint8Array(toArrayBuffer(Number(target1) as never, 0, 1))[0]).not.toBe(0xe9);
    expect(new Uint8Array(toArrayBuffer(Number(target2) as never, 0, 1))[0]).toBe(0xe9);
  });

  test('queue enable then queue disable cancels out', () => {
    initialize();
    const target = getKernel32FunctionAddress('Beep');
    detourMemory = allocateDetour();

    createHook(target, detourMemory);
    queueEnableHook(target);
    queueDisableHook(target);

    // queueEnable is now false, isEnabled is false — no change
    expect(applyQueued()).toBe(Status.Ok);
    expect(findHookEntry(target)!.isEnabled).toBe(false);
  });
});
