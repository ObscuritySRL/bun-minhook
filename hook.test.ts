import { afterEach, describe, expect, test } from 'bun:test';

import { addHookEntry, deleteHookEntry, enterSpinLock, findHookEntry, getHooks, getIsInitialized, leaveSpinLock, resetHooks, setIsInitialized } from './hook.ts';
import type { HookEntry } from './types.ts';

function createMockEntry(targetAddress: bigint): HookEntry {
  return {
    backup: new Uint8Array(8),
    detourAddress: 0x2000n,
    instructionCount: 0,
    isEnabled: false,
    newInstructionPointers: new Uint8Array(8),
    oldInstructionPointers: new Uint8Array(8),
    patchAbove: false,
    queueEnable: false,
    targetAddress,
    trampolineAddress: 0x3000n,
  };
}

afterEach(() => {
  resetHooks();
  setIsInitialized(false);
  // Ensure lock is released
  try {
    leaveSpinLock();
  } catch {
    /* already unlocked */
  }
});

describe('findHookEntry', () => {
  test('returns null when registry is empty', () => {
    expect(findHookEntry(0x1000n)).toBeNull();
  });

  test('finds existing entry by target address', () => {
    const entry = createMockEntry(0x1000n);
    addHookEntry(entry);
    expect(findHookEntry(0x1000n)).toBe(entry);
  });

  test('returns null for non-existent target', () => {
    addHookEntry(createMockEntry(0x1000n));
    expect(findHookEntry(0x2000n)).toBeNull();
  });

  test('finds correct entry among multiple', () => {
    const entry1 = createMockEntry(0x1000n);
    const entry2 = createMockEntry(0x2000n);
    const entry3 = createMockEntry(0x3000n);
    addHookEntry(entry1);
    addHookEntry(entry2);
    addHookEntry(entry3);
    expect(findHookEntry(0x2000n)).toBe(entry2);
  });
});

describe('addHookEntry', () => {
  test('adds entry to registry', () => {
    addHookEntry(createMockEntry(0x1000n));
    expect(getHooks()).toHaveLength(1);
  });

  test('adds multiple entries', () => {
    addHookEntry(createMockEntry(0x1000n));
    addHookEntry(createMockEntry(0x2000n));
    addHookEntry(createMockEntry(0x3000n));
    expect(getHooks()).toHaveLength(3);
  });
});

describe('deleteHookEntry', () => {
  test('returns false for non-existent target', () => {
    expect(deleteHookEntry(0x1000n)).toBe(false);
  });

  test('deletes existing entry', () => {
    addHookEntry(createMockEntry(0x1000n));
    expect(deleteHookEntry(0x1000n)).toBe(true);
    expect(getHooks()).toHaveLength(0);
  });

  test('uses swap-delete pattern', () => {
    addHookEntry(createMockEntry(0x1000n));
    addHookEntry(createMockEntry(0x2000n));
    addHookEntry(createMockEntry(0x3000n));
    deleteHookEntry(0x1000n);
    // After swap-delete of first element, last element (0x3000) moves to index 0
    const hooks = getHooks();
    expect(hooks).toHaveLength(2);
    expect(hooks[0]!.targetAddress).toBe(0x3000n);
    expect(hooks[1]!.targetAddress).toBe(0x2000n);
  });

  test('deletes last entry without swap', () => {
    addHookEntry(createMockEntry(0x1000n));
    addHookEntry(createMockEntry(0x2000n));
    deleteHookEntry(0x2000n);
    const hooks = getHooks();
    expect(hooks).toHaveLength(1);
    expect(hooks[0]!.targetAddress).toBe(0x1000n);
  });
});

describe('spin lock', () => {
  test('enterSpinLock and leaveSpinLock cycle', () => {
    enterSpinLock();
    leaveSpinLock();
  });

  test('throws on reentrant call', () => {
    enterSpinLock();
    expect(() => enterSpinLock()).toThrow('Reentrant call detected');
    leaveSpinLock();
  });

  test('allows re-entry after leave', () => {
    enterSpinLock();
    leaveSpinLock();
    enterSpinLock();
    leaveSpinLock();
  });
});

describe('initialization state', () => {
  test('starts uninitialized', () => {
    expect(getIsInitialized()).toBe(false);
  });

  test('setIsInitialized changes state', () => {
    setIsInitialized(true);
    expect(getIsInitialized()).toBe(true);
  });

  test('can toggle state', () => {
    setIsInitialized(true);
    setIsInitialized(false);
    expect(getIsInitialized()).toBe(false);
  });
});

describe('resetHooks', () => {
  test('clears all entries', () => {
    addHookEntry(createMockEntry(0x1000n));
    addHookEntry(createMockEntry(0x2000n));
    resetHooks();
    expect(getHooks()).toHaveLength(0);
  });
});
