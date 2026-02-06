import { ptr } from "bun:ffi";

import Kernel32 from "bun-kernel32";

// TH32CS_SNAPTHREAD flag for CreateToolhelp32Snapshot
const TH32CS_SNAPTHREAD = 0x00000004;

// THREADENTRY32 structure (28 bytes)
// Offset  0: dwSize              (DWORD, 4 bytes) — must be set to 28
// Offset  4: cntUsage            (DWORD, 4 bytes)
// Offset  8: th32ThreadID        (DWORD, 4 bytes)
// Offset 12: th32OwnerProcessID  (DWORD, 4 bytes)
// Offset 16: tpBasePri           (LONG, 4 bytes)
// Offset 20: tpDeltaPri          (LONG, 4 bytes)
// Offset 24: dwFlags             (DWORD, 4 bytes)
const THREADENTRY32_SIZE = 28;

// Reusable buffer for THREADENTRY32
const threadEntryBuffer = new ArrayBuffer(THREADENTRY32_SIZE);
const threadEntryView = new DataView(threadEntryBuffer);
const threadEntryPointer = ptr(threadEntryBuffer);

// INVALID_HANDLE_VALUE
const INVALID_HANDLE_VALUE = 0xffffffffffffffffn;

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
