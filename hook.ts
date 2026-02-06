import type { HookEntry } from "./types.ts";

let hooks: HookEntry[] = [];
let isInitialized = false;
let isLocked = false;

export function addHookEntry(entry: HookEntry): void {
	hooks.push(entry);
}

export function deleteHookEntry(target: bigint): boolean {
	const index = hooks.findIndex(h => h.targetAddress === target);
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
		throw new Error("Reentrant call detected");
	}
	isLocked = true;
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
