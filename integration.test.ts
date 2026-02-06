import { JSCallback, linkSymbols, ptr, toArrayBuffer } from 'bun:ffi';
import { afterEach, describe, expect, test } from 'bun:test';

import Kernel32 from 'bun-kernel32';

import { applyQueued, createHook, createHookApi, disableHook, enableHook, initialize, queueDisableHook, queueEnableHook, removeHook, uninitialize } from './index.ts';
import { enableHookLowLevel, getHooks, resetHooks, setIsInitialized } from './hook.ts';
import { Status, statusToString } from './status.ts';

const MEM_RELEASE = 0x00008000;

const detourAllocations: bigint[] = [];
const callbacks: JSCallback[] = [];

afterEach(() => {
  for (const hook of getHooks()) {
    if (hook.isEnabled) {
      enableHookLowLevel(hook, false);
    }
  }
  resetHooks();
  setIsInitialized(false);
  for (const addr of detourAllocations) {
    Kernel32.VirtualFree(addr, 0n, MEM_RELEASE);
  }
  detourAllocations.length = 0;
  for (const cb of callbacks) {
    cb.close();
  }
  callbacks.length = 0;
});

function allocateRetDetour(): bigint {
  const memory = Kernel32.VirtualAlloc(0n, 4096n, 0x00003000, 0x40);
  if (memory === 0n) throw new Error('VirtualAlloc failed for detour');
  new Uint8Array(toArrayBuffer(Number(memory) as never, 0, 1))[0] = 0xc3;
  detourAllocations.push(memory);
  return memory;
}

function makeDetour(returnValue: number): bigint {
  const cb = new JSCallback(() => returnValue, { args: [], returns: 'u32' });
  callbacks.push(cb);
  return BigInt(cb.ptr!);
}

function makeCountingDetour(): { address: bigint; getCount: () => number } {
  let count = 0;
  const cb = new JSCallback(
    () => {
      count++;
      return 99;
    },
    { args: [], returns: 'u32' },
  );
  callbacks.push(cb);
  return { address: BigInt(cb.ptr!), getCount: () => count };
}

function callViaTrampoline(trampolineAddress: bigint): number {
  const { symbols } = linkSymbols({
    fn: { args: [], ptr: Number(trampolineAddress) as never, returns: 'u32' },
  });
  return symbols.fn() as number;
}

describe('integration: full lifecycle', () => {
  test('createHookApi → enable → call detour → call original → disable → call original → remove → uninitialize', () => {
    expect(initialize()).toBe(Status.Ok);

    const detourAddress = makeDetour(42);

    const result = createHookApi('kernel32.dll', 'GetCurrentProcessId', detourAddress);
    expect(result.status).toBe(Status.Ok);
    expect(result.target).not.toBeNull();
    expect(result.original).not.toBeNull();

    const target = result.target!;
    const trampolineAddress = result.original!;

    // Get real PID before enabling
    const realPid = Kernel32.GetCurrentProcessId();
    expect(realPid).toBeGreaterThan(0);

    // Enable the hook
    expect(enableHook(target)).toBe(Status.Ok);

    // Call the hooked function — should return 42 from detour
    expect(Kernel32.GetCurrentProcessId()).toBe(42);

    // Call original via trampoline — should return real PID
    expect(callViaTrampoline(trampolineAddress)).toBe(realPid);

    // Disable the hook
    expect(disableHook(target)).toBe(Status.Ok);

    // Call function directly — should return real PID again
    expect(Kernel32.GetCurrentProcessId()).toBe(realPid);

    // Remove the hook
    expect(removeHook(target)).toBe(Status.Ok);

    // Uninitialize
    expect(uninitialize()).toBe(Status.Ok);
  });

  test('createHook with raw address → enable → verify detour call count → disable → verify original', () => {
    expect(initialize()).toBe(Status.Ok);

    const { address: detourAddress, getCount } = makeCountingDetour();

    // Resolve target manually
    const moduleName = Buffer.from('kernel32.dll\0', 'utf-8');
    const handle = Kernel32.GetModuleHandleA(ptr(moduleName));
    const functionName = Buffer.from('GetCurrentProcessId\0', 'utf-8');
    const functionAddress = BigInt(Kernel32.GetProcAddress(handle, ptr(functionName))!);

    const result = createHook(functionAddress, detourAddress);
    expect(result.status).toBe(Status.Ok);

    expect(enableHook(functionAddress)).toBe(Status.Ok);

    // Call should invoke detour
    expect(Kernel32.GetCurrentProcessId()).toBe(99);
    expect(getCount()).toBe(1);

    // Call again to verify callCount increments
    Kernel32.GetCurrentProcessId();
    expect(getCount()).toBe(2);

    // Disable and verify original behavior
    expect(disableHook(functionAddress)).toBe(Status.Ok);
    const realPid = Kernel32.GetCurrentProcessId();
    expect(realPid).toBeGreaterThan(0);
    expect(realPid).not.toBe(99);

    expect(uninitialize()).toBe(Status.Ok);
  });
});

describe('integration: error conditions', () => {
  test('operations before initialize return NotInitialized', () => {
    const detour = allocateRetDetour();
    expect(createHook(0x7ffe0000n, detour).status).toBe(Status.NotInitialized);
    expect(enableHook(0n)).toBe(Status.NotInitialized);
    expect(disableHook(0n)).toBe(Status.NotInitialized);
    expect(removeHook(0n)).toBe(Status.NotInitialized);
    expect(queueEnableHook(0n)).toBe(Status.NotInitialized);
    expect(queueDisableHook(0n)).toBe(Status.NotInitialized);
    expect(applyQueued()).toBe(Status.NotInitialized);
  });

  test('double initialize returns AlreadyInitialized', () => {
    expect(initialize()).toBe(Status.Ok);
    expect(initialize()).toBe(Status.AlreadyInitialized);
  });

  test('double uninitialize returns NotInitialized', () => {
    expect(initialize()).toBe(Status.Ok);
    expect(uninitialize()).toBe(Status.Ok);
    expect(uninitialize()).toBe(Status.NotInitialized);
  });

  test('hook non-existent module returns ModuleNotFound', () => {
    expect(initialize()).toBe(Status.Ok);
    const detour = allocateRetDetour();
    const result = createHookApi('nonexistent_module_xyz.dll', 'Func', detour);
    expect(result.status).toBe(Status.ModuleNotFound);
  });

  test('hook non-existent function returns FunctionNotFound', () => {
    expect(initialize()).toBe(Status.Ok);
    const detour = allocateRetDetour();
    const result = createHookApi('kernel32.dll', 'NonExistentFunc999', detour);
    expect(result.status).toBe(Status.FunctionNotFound);
  });

  test('enable already-enabled returns Enabled', () => {
    expect(initialize()).toBe(Status.Ok);
    const detour = allocateRetDetour();
    const result = createHookApi('kernel32.dll', 'Beep', detour);
    expect(result.status).toBe(Status.Ok);
    expect(enableHook(result.target!)).toBe(Status.Ok);
    expect(enableHook(result.target!)).toBe(Status.Enabled);
  });

  test('disable already-disabled returns Disabled', () => {
    expect(initialize()).toBe(Status.Ok);
    const detour = allocateRetDetour();
    const result = createHookApi('kernel32.dll', 'Beep', detour);
    expect(result.status).toBe(Status.Ok);
    expect(disableHook(result.target!)).toBe(Status.Disabled);
  });
});

describe('integration: queue operations', () => {
  test('queue enable multiple hooks and apply atomically', () => {
    expect(initialize()).toBe(Status.Ok);

    const detour1 = makeDetour(111);
    const detour2 = makeDetour(222);

    const hook1 = createHookApi('kernel32.dll', 'GetCurrentProcessId', detour1);
    const hook2 = createHookApi('kernel32.dll', 'Beep', detour2);
    expect(hook1.status).toBe(Status.Ok);
    expect(hook2.status).toBe(Status.Ok);

    // Queue both for enabling
    expect(queueEnableHook(null)).toBe(Status.Ok);

    // Not yet enabled
    const pidBefore = Kernel32.GetCurrentProcessId();
    expect(pidBefore).toBeGreaterThan(0);
    expect(pidBefore).not.toBe(111);

    // Apply atomically
    expect(applyQueued()).toBe(Status.Ok);

    // Now GetCurrentProcessId should be hooked
    expect(Kernel32.GetCurrentProcessId()).toBe(111);

    // Queue disable all and apply
    expect(queueDisableHook(null)).toBe(Status.Ok);
    expect(applyQueued()).toBe(Status.Ok);

    // Restored
    const pidAfter = Kernel32.GetCurrentProcessId();
    expect(pidAfter).toBeGreaterThan(0);
    expect(pidAfter).not.toBe(111);

    expect(uninitialize()).toBe(Status.Ok);
  });

  test('mixed queue enable/disable applied atomically', () => {
    expect(initialize()).toBe(Status.Ok);

    const detourAddress = makeDetour(777);

    const hook = createHookApi('kernel32.dll', 'GetCurrentProcessId', detourAddress);
    expect(hook.status).toBe(Status.Ok);

    // Enable directly first
    expect(enableHook(hook.target!)).toBe(Status.Ok);
    expect(Kernel32.GetCurrentProcessId()).toBe(777);

    // Queue disable
    expect(queueDisableHook(hook.target!)).toBe(Status.Ok);
    // Still enabled until apply
    expect(Kernel32.GetCurrentProcessId()).toBe(777);

    expect(applyQueued()).toBe(Status.Ok);
    // Now disabled
    const realPid = Kernel32.GetCurrentProcessId();
    expect(realPid).not.toBe(777);
    expect(realPid).toBeGreaterThan(0);

    expect(uninitialize()).toBe(Status.Ok);
  });
});

describe('integration: multiple hooks', () => {
  test('hook two functions independently', () => {
    expect(initialize()).toBe(Status.Ok);

    const detourPid = makeDetour(12345);
    const detourError = makeDetour(9999);

    const hookPid = createHookApi('kernel32.dll', 'GetCurrentProcessId', detourPid);
    const hookError = createHookApi('kernel32.dll', 'GetLastError', detourError);
    expect(hookPid.status).toBe(Status.Ok);
    expect(hookError.status).toBe(Status.Ok);

    // Enable only GetCurrentProcessId
    expect(enableHook(hookPid.target!)).toBe(Status.Ok);
    expect(Kernel32.GetCurrentProcessId()).toBe(12345);
    // GetLastError not hooked yet
    const realError = Kernel32.GetLastError();
    expect(realError).not.toBe(9999);

    // Enable GetLastError too
    expect(enableHook(hookError.target!)).toBe(Status.Ok);
    expect(Kernel32.GetLastError()).toBe(9999);

    // Disable all
    expect(disableHook(null)).toBe(Status.Ok);
    const realPid = Kernel32.GetCurrentProcessId();
    expect(realPid).toBeGreaterThan(0);
    expect(realPid).not.toBe(12345);

    expect(uninitialize()).toBe(Status.Ok);
  });
});

describe('integration: re-hook after remove', () => {
  test('remove and re-create hook on same target', () => {
    expect(initialize()).toBe(Status.Ok);

    const detour1 = makeDetour(100);

    const hook1 = createHookApi('kernel32.dll', 'GetCurrentProcessId', detour1);
    expect(hook1.status).toBe(Status.Ok);
    expect(enableHook(hook1.target!)).toBe(Status.Ok);
    expect(Kernel32.GetCurrentProcessId()).toBe(100);

    // Remove
    expect(removeHook(hook1.target!)).toBe(Status.Ok);
    const realPid = Kernel32.GetCurrentProcessId();
    expect(realPid).toBeGreaterThan(0);
    expect(realPid).not.toBe(100);

    // Re-create with different detour
    const detour2 = makeDetour(200);

    const hook2 = createHookApi('kernel32.dll', 'GetCurrentProcessId', detour2);
    expect(hook2.status).toBe(Status.Ok);
    expect(enableHook(hook2.target!)).toBe(Status.Ok);
    expect(Kernel32.GetCurrentProcessId()).toBe(200);

    expect(uninitialize()).toBe(Status.Ok);
  });
});

describe('integration: statusToString', () => {
  test('all status codes have descriptive strings', () => {
    const statuses = [
      Status.Ok,
      Status.Unknown,
      Status.AlreadyInitialized,
      Status.NotInitialized,
      Status.AlreadyCreated,
      Status.NotCreated,
      Status.Enabled,
      Status.Disabled,
      Status.NotExecutable,
      Status.UnsupportedFunction,
      Status.MemoryAlloc,
      Status.MemoryProtect,
      Status.ModuleNotFound,
      Status.FunctionNotFound,
    ];
    for (const s of statuses) {
      const str = statusToString(s);
      expect(typeof str).toBe('string');
      expect(str.length).toBeGreaterThan(0);
    }
  });
});

describe('integration: uninitialize cleans up enabled hooks', () => {
  test('uninitialize disables all enabled hooks', () => {
    expect(initialize()).toBe(Status.Ok);

    const detourAddress = makeDetour(555);

    const hook = createHookApi('kernel32.dll', 'GetCurrentProcessId', detourAddress);
    expect(hook.status).toBe(Status.Ok);
    expect(enableHook(hook.target!)).toBe(Status.Ok);
    expect(Kernel32.GetCurrentProcessId()).toBe(555);

    // Uninitialize should disable and clean up
    expect(uninitialize()).toBe(Status.Ok);

    // Function should be restored
    const realPid = Kernel32.GetCurrentProcessId();
    expect(realPid).not.toBe(555);
    expect(realPid).toBeGreaterThan(0);
  });
});
