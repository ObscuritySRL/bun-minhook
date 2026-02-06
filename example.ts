// bun-minhook-2 usage example
//
// Hook kernel32!GetCurrentProcessId to return a fake PID,
// while still being able to call the original function via the trampoline.
//
// Run: bun run example.ts

import { JSCallback, linkSymbols } from 'bun:ffi';

import { Status, createHookApi, disableHook, enableHook, initialize, removeHook, statusToString, uninitialize } from './index.ts';

// Helper to assert status and abort on failure.
function check(status: Status, operation: string): void {
  if (status !== Status.Ok) {
    throw new Error(`${operation} failed: ${statusToString(status)}`);
  }
}

// 1. Initialize the hook library. Must be called once before creating any hooks.
check(initialize(), 'initialize');

// 2. Create a detour function using JSCallback.
//    The detour replaces the original function when the hook is enabled.
//    IMPORTANT: Keep a reference to the JSCallback alive for the entire
//    duration that the hook is enabled. If the JSCallback is garbage-collected,
//    calling the hooked function will crash.
const FAKE_PID = 42;
const detourCallback = new JSCallback(() => FAKE_PID, { args: [], returns: 'u32' });

// 3. Create a hook by module and function name.
//    This resolves kernel32.dll!GetCurrentProcessId and sets up the trampoline.
//    The hook starts disabled — the original function is not yet modified.
const hook = createHookApi('kernel32.dll', 'GetCurrentProcessId', BigInt(detourCallback.ptr!));
check(hook.status, 'createHookApi');

const target = hook.target!;
const trampolineAddress = hook.original!;

// 4. Call the original function before enabling the hook — returns the real PID.
const realPid = callOriginal();
console.log(`Real PID: ${realPid}`);

// 5. Enable the hook. This patches the target function's prologue with a JMP
//    to the detour. All threads are briefly suspended during patching.
check(enableHook(target), 'enableHook');

// 6. Now calling GetCurrentProcessId goes through the detour.
const hookedPid = callOriginal();
console.log(`Hooked PID: ${hookedPid}`); // 42

// 7. Call the original function via the trampoline.
//    The trampoline contains the relocated prologue instructions followed
//    by a jump back into the original function, bypassing the hook.
const trampolinePid = callViaTrampoline(trampolineAddress);
console.log(`Trampoline (real) PID: ${trampolinePid}`);

// 8. Disable the hook. The original bytes are restored.
check(disableHook(target), 'disableHook');

const restoredPid = callOriginal();
console.log(`Restored PID: ${restoredPid}`);

// 9. Remove the hook and free the trampoline memory.
check(removeHook(target), 'removeHook');

// 10. Uninitialize the library. This disables any remaining hooks and frees
//     all allocated memory blocks.
check(uninitialize(), 'uninitialize');

// 11. Clean up the JSCallback. Safe to close now that the hook is removed.
detourCallback.close();

console.log('Done.');

// --- Helpers ---

function callOriginal(): number {
  // Use linkSymbols to call kernel32!GetCurrentProcessId.
  // When the hook is enabled, this goes through the detour.
  const { symbols } = linkSymbols({
    GetCurrentProcessId: {
      args: [],
      ptr: Number(target) as never,
      returns: 'u32',
    },
  });
  return symbols.GetCurrentProcessId() as number;
}

function callViaTrampoline(address: bigint): number {
  const { symbols } = linkSymbols({
    fn: { args: [], ptr: Number(address) as never, returns: 'u32' },
  });
  return symbols.fn() as number;
}
