export { Status, statusToString } from './status.ts';
export type { Hde64Result, HookEntry, MemoryBlock, SuspendedThread, TrampolineInfo } from './types.ts';

import { ptr, toArrayBuffer } from 'bun:ffi';

import Kernel32 from 'bun-kernel32';

import { allocateBuffer, freeBuffer, initializeBuffer, isExecutableAddress, uninitializeBuffer } from './buffer.ts';
import { addHookEntry, deleteHookEntry, enableHookLowLevel, enterSpinLock, findHookEntry, getHooks, getIsInitialized, leaveSpinLock, resetHooks, setIsInitialized } from './hook.ts';
import { Status } from './status.ts';
import { freeze, unfreeze } from './thread.ts';
import { createTrampoline } from './trampoline.ts';
import type { HookEntry } from './types.ts';
import { JMP_REL_SHORT_SIZE, JMP_REL_SIZE } from './types.ts';

export interface CreateHookResult {
  original: bigint | null;
  status: Status;
}

export interface CreateHookApiResult {
  original: bigint | null;
  status: Status;
  target: bigint | null;
}

function encodeWideString(value: string): Buffer {
  const buf = Buffer.alloc((value.length + 1) * 2);
  for (let i = 0; i < value.length; i++) {
    buf.writeUInt16LE(value.charCodeAt(i), i * 2);
  }
  return buf;
}

function enableAllHooksLowLevel(enable: boolean): Status {
  const hooks = getHooks();
  let first = -1;

  for (let i = 0; i < hooks.length; i++) {
    if (hooks[i]!.isEnabled !== enable) {
      first = i;
      break;
    }
  }

  if (first === -1) return Status.Ok;

  const suspended = freeze(hooks, enable ? 'enable' : 'disable');

  let status = Status.Ok;
  for (let i = first; i < hooks.length; i++) {
    if (hooks[i]!.isEnabled !== enable) {
      status = enableHookLowLevel(hooks[i]!, enable);
      if (status !== Status.Ok) break;
    }
  }

  unfreeze(suspended);
  return status;
}

function queueHook(target: bigint | null, queueEnable: boolean): Status {
  enterSpinLock();

  let status: Status;
  if (!getIsInitialized()) {
    status = Status.NotInitialized;
  } else if (target === null) {
    const hooks = getHooks();
    for (const hook of hooks) {
      hook.queueEnable = queueEnable;
    }
    status = Status.Ok;
  } else {
    const hook = findHookEntry(target);
    if (hook === null) {
      status = Status.NotCreated;
    } else {
      hook.queueEnable = queueEnable;
      status = Status.Ok;
    }
  }

  leaveSpinLock();
  return status;
}

function setHookEnabled(target: bigint | null, enable: boolean): Status {
  enterSpinLock();

  let status: Status;
  if (!getIsInitialized()) {
    status = Status.NotInitialized;
  } else if (target === null) {
    status = enableAllHooksLowLevel(enable);
  } else {
    const hook = findHookEntry(target);
    if (hook === null) {
      status = Status.NotCreated;
    } else if (hook.isEnabled === enable) {
      status = enable ? Status.Enabled : Status.Disabled;
    } else {
      const suspended = freeze([hook], enable ? 'enable' : 'disable');
      status = enableHookLowLevel(hook, enable);
      unfreeze(suspended);
    }
  }

  leaveSpinLock();
  return status;
}

/**
 * Apply all queued hook enable/disable operations atomically.
 * Suspends all threads once, applies all pending changes, then resumes.
 */
export function applyQueued(): Status {
  enterSpinLock();

  let status: Status;
  if (!getIsInitialized()) {
    status = Status.NotInitialized;
  } else {
    const hooks = getHooks();
    let first = -1;

    for (let i = 0; i < hooks.length; i++) {
      if (hooks[i]!.isEnabled !== hooks[i]!.queueEnable) {
        first = i;
        break;
      }
    }

    if (first === -1) {
      status = Status.Ok;
    } else {
      const suspended = freeze(hooks, 'apply_queued');
      status = Status.Ok;

      for (let i = first; i < hooks.length; i++) {
        const hook = hooks[i]!;
        if (hook.isEnabled !== hook.queueEnable) {
          status = enableHookLowLevel(hook, hook.queueEnable);
          if (status !== Status.Ok) break;
        }
      }

      unfreeze(suspended);
    }
  }

  leaveSpinLock();
  return status;
}

/**
 * Create a hook for the specified target function.
 * @param target Address of the function to hook.
 * @param detour Address of the detour function (replacement).
 * @returns The status code and the address of the trampoline (for calling the original function).
 */
export function createHook(target: bigint, detour: bigint): CreateHookResult {
  enterSpinLock();

  let status = Status.Ok;
  let original: bigint | null = null;

  if (!getIsInitialized()) {
    status = Status.NotInitialized;
  } else if (!isExecutableAddress(target) || !isExecutableAddress(detour)) {
    status = Status.NotExecutable;
  } else if (findHookEntry(target) !== null) {
    status = Status.AlreadyCreated;
  } else {
    const trampolineAddress = allocateBuffer(target);
    if (trampolineAddress === null) {
      status = Status.MemoryAlloc;
    } else {
      const trampoline = createTrampoline(target, detour, trampolineAddress);
      if (trampoline === null) {
        freeBuffer(trampolineAddress);
        status = Status.UnsupportedFunction;
      } else {
        // Backup original bytes from target
        const backupSize = trampoline.patchAbove ? JMP_REL_SIZE + JMP_REL_SHORT_SIZE : JMP_REL_SIZE;
        const backupSource = trampoline.patchAbove ? target - BigInt(JMP_REL_SIZE) : target;
        const backup = new Uint8Array(toArrayBuffer(Number(backupSource) as never, 0, backupSize)).slice();

        const entry: HookEntry = {
          backup,
          detourAddress: trampoline.relayAddress,
          instructionCount: trampoline.instructionCount,
          isEnabled: false,
          newInstructionPointers: trampoline.newInstructionPointers,
          oldInstructionPointers: trampoline.oldInstructionPointers,
          patchAbove: trampoline.patchAbove,
          queueEnable: false,
          targetAddress: target,
          trampolineAddress,
        };

        addHookEntry(entry);
        original = trampolineAddress;
      }
    }
  }

  leaveSpinLock();
  return { original, status };
}

/**
 * Create a hook for a named function in a loaded module.
 * @param moduleName Name of the loaded module (e.g., "kernel32.dll").
 * @param functionName Name of the exported function to hook.
 * @param detour Address of the detour function (replacement).
 * @returns The status code, trampoline address, and resolved target address.
 */
export function createHookApi(moduleName: string, functionName: string, detour: bigint): CreateHookApiResult {
  const wideModuleName = encodeWideString(moduleName);
  const moduleHandle = Kernel32.GetModuleHandleW(ptr(wideModuleName));
  if (moduleHandle === 0n) {
    return { original: null, status: Status.ModuleNotFound, target: null };
  }

  const ansiFunctionName = Buffer.from(functionName + '\0', 'utf-8');
  const functionAddress = Kernel32.GetProcAddress(moduleHandle, ptr(ansiFunctionName));
  if (functionAddress === null) {
    return { original: null, status: Status.FunctionNotFound, target: null };
  }

  const target = BigInt(functionAddress);
  const result = createHook(target, detour);
  return { original: result.original, status: result.status, target };
}

/**
 * Disable a hook or all hooks.
 * @param target Address of the hook to disable, or `null` to disable all hooks.
 */
export function disableHook(target: bigint | null): Status {
  return setHookEnabled(target, false);
}

/**
 * Enable a hook or all hooks.
 * @param target Address of the hook to enable, or `null` to enable all hooks.
 */
export function enableHook(target: bigint | null): Status {
  return setHookEnabled(target, true);
}

/**
 * Initialize the hooking library. Must be called before any other function.
 */
export function initialize(): Status {
  enterSpinLock();

  let status: Status;
  if (!getIsInitialized()) {
    initializeBuffer();
    setIsInitialized(true);
    status = Status.Ok;
  } else {
    status = Status.AlreadyInitialized;
  }

  leaveSpinLock();
  return status;
}

/**
 * Queue a hook to be disabled on the next `applyQueued()` call.
 * @param target Address of the hook to queue for disabling, or `null` for all hooks.
 */
export function queueDisableHook(target: bigint | null): Status {
  return queueHook(target, false);
}

/**
 * Queue a hook to be enabled on the next `applyQueued()` call.
 * @param target Address of the hook to queue for enabling, or `null` for all hooks.
 */
export function queueEnableHook(target: bigint | null): Status {
  return queueHook(target, true);
}

/**
 * Remove a previously created hook and free its trampoline memory.
 * @param target Address of the hook to remove.
 */
export function removeHook(target: bigint): Status {
  enterSpinLock();

  let status: Status;
  if (!getIsInitialized()) {
    status = Status.NotInitialized;
  } else {
    const hook = findHookEntry(target);
    if (hook === null) {
      status = Status.NotCreated;
    } else {
      if (hook.isEnabled) {
        const suspended = freeze([hook], 'disable');
        status = enableHookLowLevel(hook, false);
        unfreeze(suspended);
      } else {
        status = Status.Ok;
      }

      if (status === Status.Ok) {
        freeBuffer(hook.trampolineAddress);
        deleteHookEntry(target);
      }
    }
  }

  leaveSpinLock();
  return status;
}

/**
 * Uninitialize the hooking library, disabling and removing all hooks.
 */
export function uninitialize(): Status {
  enterSpinLock();

  let status: Status;
  if (getIsInitialized()) {
    status = enableAllHooksLowLevel(false);
    if (status === Status.Ok) {
      uninitializeBuffer();
      resetHooks();
      setIsInitialized(false);
    }
  } else {
    status = Status.NotInitialized;
  }

  leaveSpinLock();
  return status;
}
