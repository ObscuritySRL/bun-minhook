import { ptr } from 'bun:ffi';

import Kernel32 from 'bun-kernel32';

import type { HookEntry, SuspendedThread } from './types.ts';
import { JMP_REL_SIZE, THREAD_ACCESS } from './types.ts';

// TH32CS_SNAPTHREAD flag for CreateToolhelp32Snapshot
const TH32CS_SNAPTHREAD = 0x00000004;

// CONTEXT_CONTROL flag for Get/SetThreadContext
const CONTEXT_CONTROL = 0x00100001;

// CONTEXT structure (x64, 1232 bytes)
// Offset  48: ContextFlags (DWORD)
// Offset 248: Rip          (DWORD64)
const CONTEXT_SIZE = 1232;
const CONTEXT_FLAGS_OFFSET = 48;
const CONTEXT_RIP_OFFSET = 248;

// THREADENTRY32 structure (28 bytes)
const THREADENTRY32_SIZE = 28;

// Reusable buffer for THREADENTRY32
const threadEntryBuffer = new ArrayBuffer(THREADENTRY32_SIZE);
const threadEntryView = new DataView(threadEntryBuffer);
const threadEntryPointer = ptr(threadEntryBuffer);

// Reusable buffer for CONTEXT (must be 16-byte aligned — ArrayBuffer guarantees this)
const contextBuffer = new ArrayBuffer(CONTEXT_SIZE);
const contextView = new DataView(contextBuffer);
const contextPointer = ptr(contextBuffer);

// INVALID_HANDLE_VALUE
const INVALID_HANDLE_VALUE = 0xffffffffffffffffn;

// SuspendThread failure sentinel
const SUSPEND_FAILED = 0xffffffff;

export function enumerateThreads(): number[] {
  const currentProcessId = Kernel32.GetCurrentProcessId();
  const currentThreadId = Kernel32.GetCurrentThreadId();

  const snapshot = Kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
  if (snapshot === INVALID_HANDLE_VALUE || snapshot === 0n) return [];

  const threadIds: number[] = [];

  threadEntryView.setUint32(0, THREADENTRY32_SIZE, true);

  if (Kernel32.Thread32First(snapshot, threadEntryPointer)) {
    do {
      const ownerProcessId = threadEntryView.getUint32(12, true);
      const threadId = threadEntryView.getUint32(8, true);

      if (ownerProcessId === currentProcessId && threadId !== currentThreadId) {
        threadIds.push(threadId);
      }
    } while (Kernel32.Thread32Next(snapshot, threadEntryPointer));
  }

  Kernel32.CloseHandle(snapshot);

  return threadIds;
}

function findNewIp(hook: HookEntry, instructionPointer: bigint): bigint {
  for (let i = 0; i < hook.instructionCount; i++) {
    if (instructionPointer === hook.targetAddress + BigInt(hook.oldInstructionPointers[i]!)) {
      return hook.trampolineAddress + BigInt(hook.newInstructionPointers[i]!);
    }
  }
  return 0n;
}

function findOldIp(hook: HookEntry, instructionPointer: bigint): bigint {
  // Check hot patch area
  if (hook.patchAbove && instructionPointer === hook.targetAddress - BigInt(JMP_REL_SIZE)) {
    return hook.targetAddress;
  }

  // Check instruction boundaries in trampoline
  for (let i = 0; i < hook.instructionCount; i++) {
    if (instructionPointer === hook.trampolineAddress + BigInt(hook.newInstructionPointers[i]!)) {
      return hook.targetAddress + BigInt(hook.oldInstructionPointers[i]!);
    }
  }

  // Check relay function (x64: detourAddress is the relay target)
  if (instructionPointer === hook.detourAddress) {
    return hook.targetAddress;
  }

  return 0n;
}

function processThreadIps(threadHandle: bigint, hooks: HookEntry[], action: 'apply_queued' | 'disable' | 'enable'): void {
  contextView.setUint32(CONTEXT_FLAGS_OFFSET, CONTEXT_CONTROL, true);

  if (!Kernel32.GetThreadContext(threadHandle, contextPointer)) return;

  const instructionPointer = contextView.getBigUint64(CONTEXT_RIP_OFFSET, true);

  for (const hook of hooks) {
    const enable = action === 'apply_queued' ? hook.queueEnable : action === 'enable';
    if (hook.isEnabled === enable) continue;

    let newIp: bigint;
    if (enable) {
      newIp = findNewIp(hook, instructionPointer);
    } else {
      newIp = findOldIp(hook, instructionPointer);
    }

    if (newIp !== 0n) {
      contextView.setBigUint64(CONTEXT_RIP_OFFSET, newIp, true);
      Kernel32.SetThreadContext(threadHandle, contextPointer);
      break;
    }
  }
}

export function freeze(hooks: HookEntry[], action: 'apply_queued' | 'disable' | 'enable'): SuspendedThread[] {
  const threadIds = enumerateThreads();
  const suspended: SuspendedThread[] = [];

  for (const threadId of threadIds) {
    const handle = Kernel32.OpenThread(THREAD_ACCESS, 0, threadId);
    if (handle === 0n) continue;

    const previousSuspendCount = Kernel32.SuspendThread(handle);
    if (previousSuspendCount === SUSPEND_FAILED) {
      Kernel32.CloseHandle(handle);
      continue;
    }

    processThreadIps(handle, hooks, action);
    suspended.push({ handle, threadId });
  }

  return suspended;
}

export function unfreeze(suspended: SuspendedThread[]): void {
  for (const thread of suspended) {
    Kernel32.ResumeThread(thread.handle);
    Kernel32.CloseHandle(thread.handle);
  }
}
