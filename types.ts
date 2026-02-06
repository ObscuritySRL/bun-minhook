/** Hook entry tracking a single hooked function. */
export interface HookEntry {
  /** Original bytes from the target function prologue (up to 8 bytes). */
  backup: Uint8Array;
  /** Address of the detour or relay function. */
  detourAddress: bigint;
  /** Number of relocated instruction boundaries (0–8). */
  instructionCount: number;
  /** Whether this hook is currently active. */
  isEnabled: boolean;
  /** Instruction boundary offsets in the trampoline function. */
  newInstructionPointers: Uint8Array;
  /** Instruction boundary offsets in the original target function. */
  oldInstructionPointers: Uint8Array;
  /** Whether this hook uses the hot patch area above the target. */
  patchAbove: boolean;
  /** Queued enable/disable state for batch operations. */
  queueEnable: boolean;
  /** Address of the target function being hooked. */
  targetAddress: bigint;
  /** Address of the trampoline function buffer. */
  trampolineAddress: bigint;
}

/** Result from trampoline creation. */
export interface TrampolineInfo {
  /** Number of relocated instruction boundaries. */
  instructionCount: number;
  /** Instruction boundary offsets in the trampoline. */
  newInstructionPointers: Uint8Array;
  /** Instruction boundary offsets in the original target. */
  oldInstructionPointers: Uint8Array;
  /** Whether the hot patch area above the target should be used. */
  patchAbove: boolean;
  /** Address of the relay function (absolute jump to detour). */
  relayAddress: bigint;
}

/** A memory block holding multiple trampoline slots. */
export interface MemoryBlock {
  /** Base address of the allocated block (from VirtualAlloc). */
  address: bigint;
  /** Indices of free slots within this block. */
  freeSlots: number[];
  /** Number of slots currently in use. */
  usedCount: number;
}

/** Thread handle for freeze/unfreeze operations. */
export interface SuspendedThread {
  /** Win32 thread handle (from OpenThread). */
  handle: bigint;
  /** Thread ID. */
  threadId: number;
}

/** Result from HDE64 instruction length decoder. */
export interface Hde64Result {
  /** Decoded displacement value (8-bit). */
  displacement8: number;
  /** Decoded displacement value (16-bit). */
  displacement16: number;
  /** Decoded displacement value (32-bit). */
  displacement32: number;
  /** Combination of F_* flags indicating instruction properties. */
  flags: number;
  /** Decoded immediate value (8-bit). */
  immediate8: number;
  /** Decoded immediate value (16-bit). */
  immediate16: number;
  /** Decoded immediate value (32-bit). */
  immediate32: number;
  /** Decoded immediate value (64-bit). */
  immediate64: bigint;
  /** Total instruction length in bytes. */
  length: number;
  /** ModR/M byte value. */
  modrm: number;
  /** Whether a ModR/M byte is present. */
  modrmMod: number;
  /** ModR/M reg field. */
  modrmReg: number;
  /** ModR/M rm field. */
  modrmRm: number;
  /** Primary opcode byte. */
  opcode: number;
  /** Secondary opcode byte (for two-byte opcodes). */
  opcode2: number;
  /** REX prefix byte. */
  rex: number;
  /** REX.B bit. */
  rexB: number;
  /** REX.R bit. */
  rexR: number;
  /** REX.W bit. */
  rexW: number;
  /** REX.X bit. */
  rexX: number;
  /** SIB byte value. */
  sib: number;
  /** SIB base field. */
  sibBase: number;
  /** SIB index field. */
  sibIndex: number;
  /** SIB scale field. */
  sibScale: number;
}

// Jump instruction sizes (packed, no padding — matching MinHook's #pragma pack(1))
/** `EB xx` — short relative jump (8-bit displacement). */
export const JMP_REL_SHORT_SIZE = 2;
/** `E9 xxxxxxxx` — near relative jump (32-bit displacement). */
export const JMP_REL_SIZE = 5;
/** `E8 xxxxxxxx` — near relative call (32-bit displacement). */
export const CALL_REL_SIZE = 5;
/** `0F 8x xxxxxxxx` — conditional near jump (32-bit displacement). */
export const JCC_REL_SIZE = 6;
/** `FF 25 00000000 <8-byte addr>` — absolute indirect jump via RIP. */
export const JMP_ABS_SIZE = 14;
/** `FF 15 00000002 EB 08 <8-byte addr>` — absolute indirect call via RIP. */
export const CALL_ABS_SIZE = 16;
/** `7x 0E FF 25 00000000 <8-byte addr>` — conditional absolute jump. */
export const JCC_ABS_SIZE = 16;

// Memory management constants
/** Size of each memory block allocated via VirtualAlloc (one page). */
export const MEMORY_BLOCK_SIZE = 0x1000;
/** Size of each trampoline slot within a memory block (x64). */
export const MEMORY_SLOT_SIZE = 64;
/** Maximum search range for trampoline allocation from target (±512MB). */
export const MAX_MEMORY_RANGE = 0x40000000;
/** Maximum bytes of trampoline code before the relay jump (MEMORY_SLOT_SIZE - JMP_ABS_SIZE). */
export const TRAMPOLINE_MAX_SIZE = MEMORY_SLOT_SIZE - JMP_ABS_SIZE;
/** Maximum number of instruction boundaries tracked per hook. */
export const MAX_INSTRUCTION_BOUNDARIES = 8;

// Thread access rights for freeze/unfreeze
export const THREAD_ACCESS = 0x005a; // SUSPEND_RESUME | GET_CONTEXT | QUERY_INFORMATION | SET_CONTEXT
