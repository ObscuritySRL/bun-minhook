import { ptr } from 'bun:ffi';
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';

import Kernel32 from 'bun-kernel32';

import { allocateBuffer, freeBuffer, initializeBuffer, isExecutableAddress, uninitializeBuffer } from './buffer.ts';
import { MAX_MEMORY_RANGE, MEMORY_BLOCK_SIZE, MEMORY_SLOT_SIZE } from './types.ts';

// Resolve a real executable address to use as origin for buffer allocation.
// kernel32.dll is always loaded; GetTickCount64 is a stable export.
function getKernel32FunctionAddress(): bigint {
  const moduleName = Buffer.from('kernel32.dll\0', 'utf-8');
  const handle = Kernel32.GetModuleHandleA(ptr(moduleName));
  if (handle === 0n) throw new Error('Failed to get kernel32.dll handle');

  const functionName = Buffer.from('GetTickCount64\0', 'utf-8');
  const address = Kernel32.GetProcAddress(handle, ptr(functionName));
  if (address === null) throw new Error('Failed to get GetTickCount64 address');

  // GetProcAddress returns Pointer; read as bigint via DataView
  const buf = new ArrayBuffer(8);
  new DataView(buf).setBigUint64(0, BigInt(address), true);
  return new DataView(buf).getBigUint64(0, true);
}

describe('buffer', () => {
  let origin: bigint;

  beforeAll(() => {
    origin = getKernel32FunctionAddress();
    initializeBuffer();
  });

  afterAll(() => {
    uninitializeBuffer();
  });

  describe('initializeBuffer', () => {
    test('can be called multiple times without error', () => {
      expect(() => initializeBuffer()).not.toThrow();
      expect(() => initializeBuffer()).not.toThrow();
    });
  });

  describe('allocateBuffer', () => {
    test('returns a non-null address for a valid origin', () => {
      const address = allocateBuffer(origin);
      expect(address).not.toBeNull();
      expect(typeof address).toBe('bigint');
      if (address !== null) freeBuffer(address);
    });

    test('returned address is within ±512MB of origin', () => {
      const address = allocateBuffer(origin);
      expect(address).not.toBeNull();
      if (address !== null) {
        const distance = address > origin ? address - origin : origin - address;
        expect(distance).toBeLessThanOrEqual(BigInt(MAX_MEMORY_RANGE));
        freeBuffer(address);
      }
    });

    test('returned address is aligned to MEMORY_SLOT_SIZE', () => {
      const address = allocateBuffer(origin);
      expect(address).not.toBeNull();
      if (address !== null) {
        expect(Number(address % BigInt(MEMORY_SLOT_SIZE))).toBe(0);
        freeBuffer(address);
      }
    });

    test('multiple allocations return distinct addresses', () => {
      const addresses: bigint[] = [];
      for (let i = 0; i < 5; i++) {
        const address = allocateBuffer(origin);
        expect(address).not.toBeNull();
        if (address !== null) addresses.push(address);
      }
      const unique = new Set(addresses);
      expect(unique.size).toBe(addresses.length);
      for (const address of addresses) freeBuffer(address);
    });

    test('multiple allocations from same block share same page', () => {
      const a1 = allocateBuffer(origin);
      const a2 = allocateBuffer(origin);
      expect(a1).not.toBeNull();
      expect(a2).not.toBeNull();
      if (a1 !== null && a2 !== null) {
        const blockSize = BigInt(MEMORY_BLOCK_SIZE);
        const block1 = (a1 / blockSize) * blockSize;
        const block2 = (a2 / blockSize) * blockSize;
        expect(block1).toBe(block2);
        freeBuffer(a1);
        freeBuffer(a2);
      }
    });
  });

  describe('freeBuffer', () => {
    test('freed slot can be reused', () => {
      const a1 = allocateBuffer(origin);
      expect(a1).not.toBeNull();
      if (a1 !== null) {
        freeBuffer(a1);
        const a2 = allocateBuffer(origin);
        expect(a2).not.toBeNull();
        // The freed slot should be reused (same address returned via pop)
        expect(a2).toBe(a1);
        if (a2 !== null) freeBuffer(a2);
      }
    });

    test('freeing all slots releases the block', () => {
      const addresses: bigint[] = [];
      for (let i = 0; i < 3; i++) {
        const address = allocateBuffer(origin);
        expect(address).not.toBeNull();
        if (address !== null) addresses.push(address);
      }
      // Free all — block should be released (usedCount hits 0)
      for (const address of addresses) freeBuffer(address);
      // Allocating again should still work (new block created)
      const address = allocateBuffer(origin);
      expect(address).not.toBeNull();
      if (address !== null) freeBuffer(address);
    });
  });

  describe('isExecutableAddress', () => {
    test('returns true for executable memory', () => {
      const address = allocateBuffer(origin);
      expect(address).not.toBeNull();
      if (address !== null) {
        // Buffer is allocated with PAGE_EXECUTE_READWRITE
        expect(isExecutableAddress(address)).toBe(true);
        freeBuffer(address);
      }
    });

    test('returns true for kernel32 function address', () => {
      expect(isExecutableAddress(origin)).toBe(true);
    });

    test('returns false for null address', () => {
      expect(isExecutableAddress(0n)).toBe(false);
    });
  });

  describe('block exhaustion', () => {
    test('allocates new block when current block is full', () => {
      // 63 slots per block (MEMORY_BLOCK_SIZE / MEMORY_SLOT_SIZE - 1)
      const slotsPerBlock = MEMORY_BLOCK_SIZE / MEMORY_SLOT_SIZE - 1;
      const addresses: bigint[] = [];

      // Fill one full block plus one more to force a new block
      for (let i = 0; i < slotsPerBlock + 1; i++) {
        const address = allocateBuffer(origin);
        expect(address).not.toBeNull();
        if (address !== null) addresses.push(address);
      }

      // The last address should be in a different block than the first
      const blockSize = BigInt(MEMORY_BLOCK_SIZE);
      const firstBlock = (addresses[0]! / blockSize) * blockSize;
      const lastBlock = (addresses[addresses.length - 1]! / blockSize) * blockSize;
      expect(lastBlock).not.toBe(firstBlock);

      for (const address of addresses) freeBuffer(address);
    });
  });
});
