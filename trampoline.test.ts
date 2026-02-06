import { describe, expect, it, afterAll } from "bun:test";
import { ptr, toArrayBuffer } from "bun:ffi";

import Kernel32 from "bun-kernel32";

import { allocateBuffer, freeBuffer, initializeBuffer, uninitializeBuffer } from "./buffer.ts";
import { createTrampoline } from "./trampoline.ts";
import { JMP_ABS_SIZE, JMP_REL_SIZE, MEMORY_SLOT_SIZE } from "./types.ts";

function getKernel32FunctionAddress(): bigint {
	const moduleName = Buffer.from("kernel32.dll\0", "utf-8");
	const handle = Kernel32.GetModuleHandleA(ptr(moduleName));
	if (handle === 0n) throw new Error("Failed to get kernel32.dll handle");

	const functionName = Buffer.from("GetTickCount64\0", "utf-8");
	const address = Kernel32.GetProcAddress(handle, ptr(functionName));
	if (address === null) throw new Error("Failed to get GetTickCount64 address");

	const buf = new ArrayBuffer(8);
	new DataView(buf).setBigUint64(0, BigInt(address), true);
	return new DataView(buf).getBigUint64(0, true);
}

const getTickCount64Address = getKernel32FunctionAddress();

initializeBuffer();

afterAll(() => {
	uninitializeBuffer();
});

function readTrampolineBytes(address: bigint, length: number): Uint8Array {
	return new Uint8Array(toArrayBuffer(Number(address) as never, 0, length));
}

describe("createTrampoline", () => {
	it("creates trampoline for a real function (GetTickCount64)", () => {
		const trampolineSlot = allocateBuffer(getTickCount64Address);
		expect(trampolineSlot).not.toBeNull();

		// Use a dummy detour address (just needs to be non-zero)
		const dummyDetour = getTickCount64Address + 0x1000n;
		const result = createTrampoline(getTickCount64Address, dummyDetour, trampolineSlot!);

		expect(result).not.toBeNull();
		expect(result!.instructionCount).toBeGreaterThan(0);
		expect(result!.instructionCount).toBeLessThanOrEqual(8);
		expect(result!.patchAbove).toBeTypeOf("boolean");
		expect(result!.relayAddress).toBeGreaterThan(trampolineSlot!);

		// Relay should be a JMP_ABS to the detour
		const relayBytes = readTrampolineBytes(result!.relayAddress, JMP_ABS_SIZE);
		expect(relayBytes[0]).toBe(0xff);
		expect(relayBytes[1]).toBe(0x25);
		// bytes 2-5 should be 0x00000000
		expect(relayBytes[2]).toBe(0x00);
		expect(relayBytes[3]).toBe(0x00);
		expect(relayBytes[4]).toBe(0x00);
		expect(relayBytes[5]).toBe(0x00);
		// bytes 6-13 should be the detour address (little-endian)
		const view = new DataView(relayBytes.buffer, relayBytes.byteOffset);
		const storedAddress = view.getBigUint64(6, true);
		expect(storedAddress).toBe(dummyDetour);

		freeBuffer(trampolineSlot!);
	});

	it("tracks instruction boundaries correctly", () => {
		const trampolineSlot = allocateBuffer(getTickCount64Address);
		expect(trampolineSlot).not.toBeNull();

		const dummyDetour = getTickCount64Address + 0x1000n;
		const result = createTrampoline(getTickCount64Address, dummyDetour, trampolineSlot!);

		expect(result).not.toBeNull();

		// oldIPs should be monotonically increasing
		for (let i = 1; i < result!.instructionCount; i++) {
			expect(result!.oldInstructionPointers[i]).toBeGreaterThan(result!.oldInstructionPointers[i - 1]!);
		}

		// newIPs should be monotonically increasing
		for (let i = 1; i < result!.instructionCount; i++) {
			expect(result!.newInstructionPointers[i]).toBeGreaterThan(result!.newInstructionPointers[i - 1]!);
		}

		// First boundaries start at 0
		expect(result!.oldInstructionPointers[0]).toBe(0);
		expect(result!.newInstructionPointers[0]).toBe(0);

		freeBuffer(trampolineSlot!);
	});

	it("copies at least JMP_REL_SIZE bytes from target", () => {
		const trampolineSlot = allocateBuffer(getTickCount64Address);
		expect(trampolineSlot).not.toBeNull();

		const dummyDetour = getTickCount64Address + 0x1000n;
		const result = createTrampoline(getTickCount64Address, dummyDetour, trampolineSlot!);

		expect(result).not.toBeNull();

		// The last oldIP + instruction length should be >= JMP_REL_SIZE
		const lastIndex = result!.instructionCount - 1;
		const lastOldIp = result!.oldInstructionPointers[lastIndex]!;
		// The trampoline should have copied enough for the JMP_REL patch
		expect(lastOldIp).toBeGreaterThanOrEqual(JMP_REL_SIZE - 1);

		freeBuffer(trampolineSlot!);
	});

	it("writes trampoline bytes to executable memory", () => {
		const trampolineSlot = allocateBuffer(getTickCount64Address);
		expect(trampolineSlot).not.toBeNull();

		const dummyDetour = getTickCount64Address + 0x1000n;
		const result = createTrampoline(getTickCount64Address, dummyDetour, trampolineSlot!);

		expect(result).not.toBeNull();

		// The trampoline memory should not be all zeros
		const trampolineBytes = readTrampolineBytes(trampolineSlot!, MEMORY_SLOT_SIZE);
		let hasNonZero = false;
		for (let i = 0; i < 14; i++) {
			if (trampolineBytes[i] !== 0) { hasNonZero = true; break; }
		}
		expect(hasNonZero).toBe(true);

		freeBuffer(trampolineSlot!);
	});

	it("appends JMP_ABS return jump to remaining target code", () => {
		const trampolineSlot = allocateBuffer(getTickCount64Address);
		expect(trampolineSlot).not.toBeNull();

		const dummyDetour = getTickCount64Address + 0x1000n;
		const result = createTrampoline(getTickCount64Address, dummyDetour, trampolineSlot!);

		expect(result).not.toBeNull();

		// The instruction before the relay should be a JMP_ABS back to target+copiedBytes
		// The relay starts at relayAddress, so the JMP back is just before it
		const relayOffset = Number(result!.relayAddress - trampolineSlot!);
		const jmpBackOffset = relayOffset - JMP_ABS_SIZE;

		if (jmpBackOffset >= 0) {
			const trampolineBytes = readTrampolineBytes(trampolineSlot!, MEMORY_SLOT_SIZE);
			// Check for FF 25 pattern
			expect(trampolineBytes[jmpBackOffset]).toBe(0xff);
			expect(trampolineBytes[jmpBackOffset + 1]).toBe(0x25);
		}

		freeBuffer(trampolineSlot!);
	});
});
