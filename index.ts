export { Status, statusToString } from "./status.ts";
export type { Hde64Result, HookEntry, MemoryBlock, SuspendedThread, TrampolineInfo } from "./types.ts";

import { Status } from "./status.ts";

interface CreateHookResult {
	original: bigint | null;
	status: Status;
}

interface CreateHookApiResult {
	original: bigint | null;
	status: Status;
	target: bigint | null;
}

/**
 * Apply all queued hook enable/disable operations atomically.
 * Suspends all threads once, applies all pending changes, then resumes.
 */
export function applyQueued(): Status {
	return Status.NotInitialized;
}

/**
 * Create a hook for the specified target function.
 * @param target Address of the function to hook.
 * @param detour Address of the detour function (replacement).
 * @returns The status code and the address of the trampoline (for calling the original function).
 */
export function createHook(target: bigint, detour: bigint): CreateHookResult {
	void target;
	void detour;
	return { original: null, status: Status.NotInitialized };
}

/**
 * Create a hook for a named function in a loaded module.
 * @param moduleName Name of the loaded module (e.g., "kernel32.dll").
 * @param functionName Name of the exported function to hook.
 * @param detour Address of the detour function (replacement).
 * @returns The status code, trampoline address, and resolved target address.
 */
export function createHookApi(moduleName: string, functionName: string, detour: bigint): CreateHookApiResult {
	void moduleName;
	void functionName;
	void detour;
	return { original: null, status: Status.NotInitialized, target: null };
}

/**
 * Disable a hook or all hooks.
 * @param target Address of the hook to disable, or `null` to disable all hooks.
 */
export function disableHook(target: bigint | null): Status {
	void target;
	return Status.NotInitialized;
}

/**
 * Enable a hook or all hooks.
 * @param target Address of the hook to enable, or `null` to enable all hooks.
 */
export function enableHook(target: bigint | null): Status {
	void target;
	return Status.NotInitialized;
}

/**
 * Initialize the hooking library. Must be called before any other function.
 */
export function initialize(): Status {
	return Status.NotInitialized;
}

/**
 * Queue a hook to be disabled on the next `applyQueued()` call.
 * @param target Address of the hook to queue for disabling, or `null` for all hooks.
 */
export function queueDisableHook(target: bigint | null): Status {
	void target;
	return Status.NotInitialized;
}

/**
 * Queue a hook to be enabled on the next `applyQueued()` call.
 * @param target Address of the hook to queue for enabling, or `null` for all hooks.
 */
export function queueEnableHook(target: bigint | null): Status {
	void target;
	return Status.NotInitialized;
}

/**
 * Remove a previously created hook and free its trampoline memory.
 * @param target Address of the hook to remove.
 */
export function removeHook(target: bigint): Status {
	void target;
	return Status.NotInitialized;
}

/**
 * Uninitialize the hooking library, disabling and removing all hooks.
 */
export function uninitialize(): Status {
	return Status.NotInitialized;
}
