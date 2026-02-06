import { ptr } from 'bun:ffi';

import Kernel32 from 'bun-kernel32';

import type { MemoryBlock } from './types.ts';
import { MAX_MEMORY_RANGE, MEMORY_BLOCK_SIZE, MEMORY_SLOT_SIZE } from './types.ts';

// MEMORY_BASIC_INFORMATION (x64): 48 bytes
// Offset  0: BaseAddress      (PVOID, 8 bytes)
// Offset  8: AllocationBase   (PVOID, 8 bytes)
// Offset 16: AllocationProtect (DWORD, 4 bytes)
// Offset 20: PartitionId      (WORD, 2 bytes)
// Offset 24: RegionSize       (SIZE_T, 8 bytes)
// Offset 32: State            (DWORD, 4 bytes)
// Offset 36: Protect          (DWORD, 4 bytes)
// Offset 40: Type             (DWORD, 4 bytes)
const MEMORY_BASIC_INFORMATION_SIZE = 48;

// SYSTEM_INFO (x64): 48 bytes
// Offset  0: wProcessorArchitecture    (WORD) + wReserved (WORD)
// Offset  4: dwPageSize                (DWORD)
// Offset  8: lpMinimumApplicationAddress (LPVOID, 8 bytes)
// Offset 16: lpMaximumApplicationAddress (LPVOID, 8 bytes)
// Offset 24: dwActiveProcessorMask     (DWORD_PTR, 8 bytes)
// Offset 32: dwNumberOfProcessors      (DWORD)
// Offset 36: dwProcessorType           (DWORD)
// Offset 40: dwAllocationGranularity   (DWORD)
// Offset 44: wProcessorLevel (WORD) + wProcessorRevision (WORD)
const SYSTEM_INFO_SIZE = 48;

// MEM_FREE state value from Win32
const MEM_FREE = 0x00010000;

// PAGE_EXECUTE flags for checking executable addresses
const PAGE_EXECUTE_FLAGS = 0x10 | 0x20 | 0x40 | 0x80;

// MEM_COMMIT state value
const MEM_COMMIT = 0x00001000;

// Allocation constants
const MEM_COMMIT_RESERVE = 0x00003000; // MEM_COMMIT | MEM_RESERVE
const MEM_RELEASE = 0x00008000;
const PAGE_EXECUTE_READWRITE = 0x40;

// Max slots per block: (MEMORY_BLOCK_SIZE / MEMORY_SLOT_SIZE) - 1 (slot 0 is header)
const SLOTS_PER_BLOCK = MEMORY_BLOCK_SIZE / MEMORY_SLOT_SIZE - 1;

// Reusable buffers for FFI calls
const mbiBuffer = new ArrayBuffer(MEMORY_BASIC_INFORMATION_SIZE);
const mbiView = new DataView(mbiBuffer);
const mbiPointer = ptr(mbiBuffer);

const siBuffer = new ArrayBuffer(SYSTEM_INFO_SIZE);
const siView = new DataView(siBuffer);
const siPointer = ptr(siBuffer);

let allocationGranularity = 0;
let minimumAddress = 0n;
let maximumAddress = 0n;

const memoryBlocks: MemoryBlock[] = [];

function ensureSystemInfo(): void {
  if (allocationGranularity !== 0) return;
  Kernel32.GetSystemInfo(siPointer);
  allocationGranularity = siView.getUint32(40, true);
  minimumAddress = siView.getBigUint64(8, true);
  maximumAddress = siView.getBigUint64(16, true);
}

function findPreviousFreeRegion(address: bigint, minAddress: bigint): bigint | null {
  const granularity = BigInt(allocationGranularity);
  let tryAddress = address - (address % granularity) - granularity;

  while (tryAddress >= minAddress) {
    const result = Kernel32.VirtualQuery(tryAddress, mbiPointer, BigInt(MEMORY_BASIC_INFORMATION_SIZE));
    if (result === 0n) break;

    const state = mbiView.getUint32(32, true);
    if (state === MEM_FREE) return tryAddress;

    const allocationBase = mbiView.getBigUint64(8, true);
    if (allocationBase < granularity) break;

    tryAddress = allocationBase - granularity;
  }

  return null;
}

function findNextFreeRegion(address: bigint, maxAddress: bigint): bigint | null {
  const granularity = BigInt(allocationGranularity);
  let tryAddress = address - (address % granularity) + granularity;

  while (tryAddress <= maxAddress) {
    const result = Kernel32.VirtualQuery(tryAddress, mbiPointer, BigInt(MEMORY_BASIC_INFORMATION_SIZE));
    if (result === 0n) break;

    const state = mbiView.getUint32(32, true);
    if (state === MEM_FREE) return tryAddress;

    const baseAddress = mbiView.getBigUint64(0, true);
    const regionSize = mbiView.getBigUint64(24, true);
    tryAddress = baseAddress + regionSize;

    // Round up to allocation granularity
    tryAddress = tryAddress + granularity - 1n;
    tryAddress -= tryAddress % granularity;
  }

  return null;
}

function createBlock(address: bigint): MemoryBlock {
  const freeSlots: number[] = [];
  for (let i = SLOTS_PER_BLOCK; i >= 1; i--) {
    freeSlots.push(i);
  }
  return { address, freeSlots, usedCount: 0 };
}

function getMemoryBlock(origin: bigint): MemoryBlock | null {
  ensureSystemInfo();

  let minAddress = minimumAddress;
  let maxAddress = maximumAddress;
  const range = BigInt(MAX_MEMORY_RANGE);

  if (origin > range && minAddress < origin - range) minAddress = origin - range;

  if (maxAddress > origin + range) maxAddress = origin + range;

  // Make room for MEMORY_BLOCK_SIZE bytes
  maxAddress -= BigInt(MEMORY_BLOCK_SIZE - 1);

  // Check existing blocks for a reachable one with free slots
  for (const block of memoryBlocks) {
    if (block.address < minAddress || block.address >= maxAddress) continue;
    if (block.freeSlots.length > 0) return block;
  }

  // Search backward for free region
  let blockAddress: bigint | null = null;
  let searchAddress = origin;
  while (searchAddress >= minAddress) {
    const freeRegion = findPreviousFreeRegion(searchAddress, minAddress);
    if (freeRegion === null) break;

    const allocated = Kernel32.VirtualAlloc(freeRegion, BigInt(MEMORY_BLOCK_SIZE), MEM_COMMIT_RESERVE, PAGE_EXECUTE_READWRITE);
    if (allocated !== 0n) {
      blockAddress = allocated;
      break;
    }
    searchAddress = freeRegion;
  }

  // Search forward if backward failed
  if (blockAddress === null) {
    searchAddress = origin;
    while (searchAddress <= maxAddress) {
      const freeRegion = findNextFreeRegion(searchAddress, maxAddress);
      if (freeRegion === null) break;

      const allocated = Kernel32.VirtualAlloc(freeRegion, BigInt(MEMORY_BLOCK_SIZE), MEM_COMMIT_RESERVE, PAGE_EXECUTE_READWRITE);
      if (allocated !== 0n) {
        blockAddress = allocated;
        break;
      }
      searchAddress = freeRegion;
    }
  }

  if (blockAddress === null) return null;

  const block = createBlock(blockAddress);
  memoryBlocks.push(block);
  return block;
}

export function allocateBuffer(origin: bigint): bigint | null {
  const block = getMemoryBlock(origin);
  if (block === null) return null;

  const slotIndex = block.freeSlots.pop();
  if (slotIndex === undefined) return null;

  block.usedCount++;
  return block.address + BigInt(slotIndex * MEMORY_SLOT_SIZE);
}

export function freeBuffer(address: bigint): void {
  const blockSize = BigInt(MEMORY_BLOCK_SIZE);
  const targetBlockAddress = (address / blockSize) * blockSize;

  for (let i = 0; i < memoryBlocks.length; i++) {
    const block = memoryBlocks[i]!;
    if (block.address !== targetBlockAddress) continue;

    const slotIndex = Number(address - block.address) / MEMORY_SLOT_SIZE;
    block.freeSlots.push(slotIndex);
    block.usedCount--;

    // Free the entire block if unused
    if (block.usedCount === 0) {
      memoryBlocks.splice(i, 1);
      Kernel32.VirtualFree(block.address, 0n, MEM_RELEASE);
    }
    return;
  }
}

export function initializeBuffer(): void {
  // Eagerly load system info
  ensureSystemInfo();
}

export function isExecutableAddress(address: bigint): boolean {
  const result = Kernel32.VirtualQuery(address, mbiPointer, BigInt(MEMORY_BASIC_INFORMATION_SIZE));
  if (result === 0n) return false;

  const state = mbiView.getUint32(32, true);
  const protect = mbiView.getUint32(36, true);
  return state === MEM_COMMIT && (protect & PAGE_EXECUTE_FLAGS) !== 0;
}

export function uninitializeBuffer(): void {
  while (memoryBlocks.length > 0) {
    const block = memoryBlocks.pop()!;
    Kernel32.VirtualFree(block.address, 0n, MEM_RELEASE);
  }
  allocationGranularity = 0;
}
