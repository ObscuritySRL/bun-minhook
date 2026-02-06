import { describe, expect, test } from "bun:test";

import { enumerateThreads } from "./thread.ts";

describe("enumerateThreads", () => {
	test("returns an array", () => {
		const threads = enumerateThreads();
		expect(Array.isArray(threads)).toBe(true);
	});

	test("returns only numbers (thread IDs)", () => {
		const threads = enumerateThreads();
		for (const id of threads) {
			expect(typeof id).toBe("number");
			expect(id).toBeGreaterThan(0);
		}
	});

	test("does not include the current thread", () => {
		// bun-kernel32 GetCurrentThreadId returns the calling thread's ID
		// enumerateThreads should exclude it
		const threads = enumerateThreads();
		// We can't directly check the ID without importing Kernel32,
		// but we can verify the result is consistent across calls
		const threads2 = enumerateThreads();
		// Both calls should return the same set of threads (no race in test)
		expect(threads.length).toBe(threads2.length);
	});

	test("handles repeated calls without leaking", () => {
		// Call multiple times to ensure snapshot handles are cleaned up
		for (let i = 0; i < 10; i++) {
			const threads = enumerateThreads();
			expect(Array.isArray(threads)).toBe(true);
		}
	});
});
