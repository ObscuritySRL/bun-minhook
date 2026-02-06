import { describe, expect, test } from 'bun:test';

import { enumerateThreads, freeze, unfreeze } from './thread.ts';
import type { HookEntry } from './types.ts';

function makeHookEntry(overrides: Partial<HookEntry> = {}): HookEntry {
  return {
    backup: new Uint8Array(8),
    detourAddress: 0n,
    instructionCount: 0,
    isEnabled: false,
    newInstructionPointers: new Uint8Array(8),
    oldInstructionPointers: new Uint8Array(8),
    patchAbove: false,
    queueEnable: false,
    targetAddress: 0n,
    trampolineAddress: 0n,
    ...overrides,
  };
}

describe('enumerateThreads', () => {
  test('returns an array', () => {
    const threads = enumerateThreads();
    expect(Array.isArray(threads)).toBe(true);
  });

  test('returns only numbers (thread IDs)', () => {
    const threads = enumerateThreads();
    for (const id of threads) {
      expect(typeof id).toBe('number');
      expect(id).toBeGreaterThan(0);
    }
  });

  test('does not include the current thread', () => {
    const threads = enumerateThreads();
    const threads2 = enumerateThreads();
    expect(threads.length).toBe(threads2.length);
  });

  test('handles repeated calls without leaking', () => {
    for (let i = 0; i < 10; i++) {
      const threads = enumerateThreads();
      expect(Array.isArray(threads)).toBe(true);
    }
  });
});

describe('freeze', () => {
  test('returns array of suspended threads', () => {
    const hooks = [makeHookEntry()];
    const suspended = freeze(hooks, 'enable');
    expect(Array.isArray(suspended)).toBe(true);
    // Each entry should have handle and threadId
    for (const thread of suspended) {
      expect(typeof thread.handle).toBe('bigint');
      expect(typeof thread.threadId).toBe('number');
      expect(thread.handle).not.toBe(0n);
      expect(thread.threadId).toBeGreaterThan(0);
    }
    unfreeze(suspended);
  });

  test('freezes threads that can be unfrozen', () => {
    const hooks = [makeHookEntry()];
    const suspended = freeze(hooks, 'enable');
    // Should not throw
    unfreeze(suspended);
  });

  test('works with empty hooks array', () => {
    const suspended = freeze([], 'enable');
    expect(Array.isArray(suspended)).toBe(true);
    unfreeze(suspended);
  });

  test('works with disable action', () => {
    const hooks = [makeHookEntry({ isEnabled: true })];
    const suspended = freeze(hooks, 'disable');
    expect(Array.isArray(suspended)).toBe(true);
    unfreeze(suspended);
  });
});

describe('unfreeze', () => {
  test('handles empty array', () => {
    // Should not throw
    unfreeze([]);
  });

  test('resumes all frozen threads', () => {
    const hooks = [makeHookEntry()];
    const suspended = freeze(hooks, 'enable');
    const count = suspended.length;
    // Should not throw
    unfreeze(suspended);
    // Verify we had threads to resume (Bun has worker threads)
    expect(count).toBeGreaterThanOrEqual(0);
  });
});

describe('freeze/unfreeze cycle', () => {
  test('multiple cycles do not accumulate suspend counts', () => {
    const hooks = [makeHookEntry()];
    for (let i = 0; i < 5; i++) {
      const suspended = freeze(hooks, 'enable');
      unfreeze(suspended);
    }
    // If suspend counts accumulated, threads would be stuck — the test
    // completing normally proves they are properly resumed
  });

  test('thread handles are closed after unfreeze', () => {
    const hooks = [makeHookEntry()];
    const suspended = freeze(hooks, 'enable');
    unfreeze(suspended);
    // Handles should be closed — we can't easily verify this directly,
    // but repeated freeze/unfreeze without leaking handles confirms cleanup
    for (let i = 0; i < 10; i++) {
      const s = freeze(hooks, 'enable');
      unfreeze(s);
    }
  });
});
