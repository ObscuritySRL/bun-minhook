import { ptr, toArrayBuffer } from 'bun:ffi';
import { afterEach, describe, expect, test } from 'bun:test';

import Kernel32 from 'bun-kernel32';

import { createHook, enableHook, initialize, removeHook, uninitialize } from './index.ts';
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

describe('removeHook', () => {
  test('returns NotInitialized when not initialized', () => {
    expect(removeHook(0n)).toBe(Status.NotInitialized);
  });

  test('returns NotCreated for unknown target', () => {
    initialize();
    expect(removeHook(0xdeadbeefn)).toBe(Status.NotCreated);
  });

  test('removes a disabled hook', () => {
    initialize();
    const target = getKernel32FunctionAddress('Beep');
    detourMemory = allocateDetour();

    const result = createHook(target, detourMemory);
    expect(result.status).toBe(Status.Ok);
    expect(findHookEntry(target)).not.toBeNull();

    const status = removeHook(target);
    expect(status).toBe(Status.Ok);
    expect(findHookEntry(target)).toBeNull();
    expect(getHooks().length).toBe(0);
  });

  test('disables and removes an enabled hook', () => {
    initialize();
    const target = getKernel32FunctionAddress('Beep');
    detourMemory = allocateDetour();

    const originalBytes = new Uint8Array(toArrayBuffer(Number(target) as never, 0, 5)).slice();

    createHook(target, detourMemory);
    enableHook(target);
    expect(findHookEntry(target)!.isEnabled).toBe(true);

    const status = removeHook(target);
    expect(status).toBe(Status.Ok);
    expect(findHookEntry(target)).toBeNull();

    // Verify original bytes were restored
    const restoredBytes = new Uint8Array(toArrayBuffer(Number(target) as never, 0, 5));
    for (let i = 0; i < 5; i++) {
      expect(restoredBytes[i]).toBe(originalBytes[i]);
    }
  });

  test('removes one hook while others remain', () => {
    initialize();
    const target1 = getKernel32FunctionAddress('Beep');
    const target2 = getKernel32FunctionAddress('GetLastError');
    detourMemory = allocateDetour();

    createHook(target1, detourMemory);
    createHook(target2, detourMemory);
    expect(getHooks().length).toBe(2);

    const status = removeHook(target1);
    expect(status).toBe(Status.Ok);
    expect(getHooks().length).toBe(1);
    expect(findHookEntry(target1)).toBeNull();
    expect(findHookEntry(target2)).not.toBeNull();
  });

  test('returns NotCreated after double remove', () => {
    initialize();
    const target = getKernel32FunctionAddress('Beep');
    detourMemory = allocateDetour();

    createHook(target, detourMemory);
    expect(removeHook(target)).toBe(Status.Ok);
    expect(removeHook(target)).toBe(Status.NotCreated);
  });

  test('can create a new hook after removing the old one', () => {
    initialize();
    const target = getKernel32FunctionAddress('Beep');
    detourMemory = allocateDetour();

    createHook(target, detourMemory);
    removeHook(target);

    const result = createHook(target, detourMemory);
    expect(result.status).toBe(Status.Ok);
    expect(result.original).not.toBeNull();
    expect(findHookEntry(target)).not.toBeNull();
  });

  test('uninitialize cleans up after removeHook', () => {
    initialize();
    const target = getKernel32FunctionAddress('Beep');
    detourMemory = allocateDetour();

    createHook(target, detourMemory);
    removeHook(target);

    const status = uninitialize();
    expect(status).toBe(Status.Ok);
  });
});
