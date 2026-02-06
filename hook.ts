import { ptr, toArrayBuffer } from 'bun:ffi';

import Kernel32 from 'bun-kernel32';

import { Status } from './status.ts';
import type { HookEntry } from './types.ts';
import { JMP_REL_SHORT_SIZE, JMP_REL_SIZE } from './types.ts';

// PAGE_EXECUTE_READWRITE for patching
const PAGE_EXECUTE_READWRITE = 0x40;

// Reusable buffer for VirtualProtect's lpflOldProtect out-parameter (4 bytes = DWORD)
const oldProtectBuffer = new ArrayBuffer(4);
const oldProtectView = new DataView(oldProtectBuffer);
const oldProtectPointer = ptr(oldProtectBuffer);

let hooks: HookEntry[] = [];
let isInitialized = false;
let isLocked = false;

export function addHookEntry(entry: HookEntry): void {
  hooks.push(entry);
}

export function deleteHookEntry(target: bigint): boolean {
  const index = hooks.findIndex((h) => h.targetAddress === target);
  if (index === -1) return false;

  // Swap with last element and pop (matches MinHook's delete-by-swap pattern)
  const last = hooks.length - 1;
  if (index < last) {
    hooks[index] = hooks[last]!;
  }
  hooks.pop();
  return true;
}

export function enterSpinLock(): void {
  if (isLocked) {
    throw new Error('Reentrant call detected');
  }
  isLocked = true;
}

export function enableHookLowLevel(hook: HookEntry, enable: boolean): Status {
  let patchTarget = hook.targetAddress;
  let patchSize = JMP_REL_SIZE;

  if (hook.patchAbove) {
    patchTarget -= BigInt(JMP_REL_SIZE);
    patchSize += JMP_REL_SHORT_SIZE;
  }

  // Change memory protection to allow writing
  if (!Kernel32.VirtualProtect(patchTarget, BigInt(patchSize), PAGE_EXECUTE_READWRITE, oldProtectPointer)) {
    return Status.MemoryProtect;
  }

  const patchBuffer = new Uint8Array(toArrayBuffer(Number(patchTarget) as never, 0, patchSize));

  if (enable) {
    // Write JMP_REL: E9 <rel32> where rel32 = detourAddress - (patchTarget + 5)
    patchBuffer[0] = 0xe9;
    const relativeOffset = Number(hook.detourAddress - (patchTarget + BigInt(JMP_REL_SIZE)));
    patchBuffer[1] = relativeOffset & 0xff;
    patchBuffer[2] = (relativeOffset >>> 8) & 0xff;
    patchBuffer[3] = (relativeOffset >>> 16) & 0xff;
    patchBuffer[4] = (relativeOffset >>> 24) & 0xff;

    if (hook.patchAbove) {
      // Write JMP_REL_SHORT at original target: EB F9 (jump back -7)
      patchBuffer[JMP_REL_SIZE] = 0xeb;
      patchBuffer[JMP_REL_SIZE + 1] = 0xf9; // 0 - (2 + 5) = -7 = 0xF9
    }
  } else {
    // Restore backup bytes
    patchBuffer.set(hook.backup.subarray(0, patchSize));
  }

  // Restore original memory protection
  const savedProtect = oldProtectView.getUint32(0, true);
  Kernel32.VirtualProtect(patchTarget, BigInt(patchSize), savedProtect, oldProtectPointer);

  // Flush instruction cache
  Kernel32.FlushInstructionCache(
    Kernel32.GetCurrentProcess(),
    Number(patchTarget) as never,
    BigInt(patchSize) as never, // bun-kernel32 types dwSize as LPVOID but FFI is u64
  );

  hook.isEnabled = enable;
  hook.queueEnable = enable;

  return Status.Ok;
}

export function findHookEntry(target: bigint): HookEntry | null {
  for (const hook of hooks) {
    if (hook.targetAddress === target) return hook;
  }
  return null;
}

export function getHooks(): HookEntry[] {
  return hooks;
}

export function getIsInitialized(): boolean {
  return isInitialized;
}

export function leaveSpinLock(): void {
  isLocked = false;
}

export function setIsInitialized(value: boolean): void {
  isInitialized = value;
}

export function resetHooks(): void {
  hooks = [];
}
