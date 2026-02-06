import { toArrayBuffer } from 'bun:ffi';

import { F_ERROR, hde64Decode } from './hde64.ts';
import { isExecutableAddress } from './buffer.ts';
import type { TrampolineInfo } from './types.ts';
import { CALL_ABS_SIZE, JCC_ABS_SIZE, JMP_ABS_SIZE, JMP_REL_SHORT_SIZE, JMP_REL_SIZE, MAX_INSTRUCTION_BOUNDARIES, MEMORY_SLOT_SIZE, TRAMPOLINE_MAX_SIZE } from './types.ts';

function isCodePadding(code: Uint8Array, offset: number, size: number): boolean {
  const firstByte = code[offset]!;
  if (firstByte !== 0x00 && firstByte !== 0x90 && firstByte !== 0xcc) return false;
  for (let i = 1; i < size; i++) {
    if (code[offset + i] !== firstByte) return false;
  }
  return true;
}

function readBytes(address: bigint, length: number): Uint8Array {
  return new Uint8Array(toArrayBuffer(Number(address) as never, 0, length));
}

function writeUint32LE(buffer: Uint8Array, offset: number, value: number): void {
  buffer[offset] = value & 0xff;
  buffer[offset + 1] = (value >>> 8) & 0xff;
  buffer[offset + 2] = (value >>> 16) & 0xff;
  buffer[offset + 3] = (value >>> 24) & 0xff;
}

function writeUint64LE(buffer: Uint8Array, offset: number, value: bigint): void {
  const low = Number(value & 0xffffffffn);
  const high = Number((value >> 32n) & 0xffffffffn);
  writeUint32LE(buffer, offset, low);
  writeUint32LE(buffer, offset + 4, high);
}

function toSigned32(value: number): number {
  return value | 0;
}

function toSigned8(value: number): number {
  return (value << 24) >> 24;
}

/** Write a JMP_ABS (14 bytes): FF 25 00000000 <8-byte address> */
function writeJmpAbs(buffer: Uint8Array, offset: number, address: bigint): void {
  buffer[offset] = 0xff;
  buffer[offset + 1] = 0x25;
  writeUint32LE(buffer, offset + 2, 0x00000000);
  writeUint64LE(buffer, offset + 6, address);
}

/** Write a CALL_ABS (16 bytes): FF 15 00000002 EB 08 <8-byte address> */
function writeCallAbs(buffer: Uint8Array, offset: number, address: bigint): void {
  buffer[offset] = 0xff;
  buffer[offset + 1] = 0x15;
  writeUint32LE(buffer, offset + 2, 0x00000002);
  buffer[offset + 6] = 0xeb;
  buffer[offset + 7] = 0x08;
  writeUint64LE(buffer, offset + 8, address);
}

/** Write a JCC_ABS (16 bytes): 7x 0E FF 25 00000000 <8-byte address> */
function writeJccAbs(buffer: Uint8Array, offset: number, condition: number, address: bigint): void {
  buffer[offset] = 0x71 ^ condition;
  buffer[offset + 1] = 0x0e;
  buffer[offset + 2] = 0xff;
  buffer[offset + 3] = 0x25;
  writeUint32LE(buffer, offset + 4, 0x00000000);
  writeUint64LE(buffer, offset + 8, address);
}

export function createTrampoline(targetAddress: bigint, detourAddress: bigint, trampolineAddress: bigint): TrampolineInfo | null {
  const targetBytes = readBytes(targetAddress, 128);
  const trampolineBuffer = new Uint8Array(MEMORY_SLOT_SIZE);

  const oldInstructionPointers = new Uint8Array(MAX_INSTRUCTION_BOUNDARIES);
  const newInstructionPointers = new Uint8Array(MAX_INSTRUCTION_BOUNDARIES);
  let instructionCount = 0;
  let patchAbove = false;

  let oldPosition = 0;
  let newPosition = 0;
  let jumpDestination = 0n;
  let finished = false;

  do {
    const hs = hde64Decode(targetBytes, oldPosition);
    if (hs.flags & F_ERROR) return null;

    const oldInstructionAddress = targetAddress + BigInt(oldPosition);
    const newInstructionAddress = trampolineAddress + BigInt(newPosition);

    let copySource: Uint8Array;
    let copySize: number;

    if (oldPosition >= JMP_REL_SIZE) {
      // Enough bytes copied — append JMP back to remaining target code
      const returnBuffer = new Uint8Array(JMP_ABS_SIZE);
      writeJmpAbs(returnBuffer, 0, oldInstructionAddress);
      copySource = returnBuffer;
      copySize = JMP_ABS_SIZE;
      finished = true;
    } else if ((hs.modrm & 0xc7) === 0x05) {
      // RIP-relative addressing (ModR/M = 00???101B)
      const instructionBuffer = new Uint8Array(hs.length);
      instructionBuffer.set(targetBytes.subarray(oldPosition, oldPosition + hs.length));

      // Recalculate displacement: target stays same, but instruction moved
      const immediateSize = (hs.flags & 0x3c) >> 2;
      const relativeAddressOffset = hs.length - immediateSize - 4;
      const originalDisplacement = toSigned32(hs.displacement32);
      const originalTarget = oldInstructionAddress + BigInt(hs.length) + BigInt(originalDisplacement);
      const newDisplacement = Number(originalTarget - (newInstructionAddress + BigInt(hs.length)));
      writeUint32LE(instructionBuffer, relativeAddressOffset, newDisplacement);

      copySource = instructionBuffer;
      copySize = hs.length;

      // Complete if indirect JMP [RIP+disp] (FF /4)
      if (hs.opcode === 0xff && hs.modrmReg === 4) finished = true;
    } else if (hs.opcode === 0xe8) {
      // Direct relative CALL → CALL_ABS
      const destination = oldInstructionAddress + BigInt(hs.length) + BigInt(toSigned32(hs.immediate32));
      const callBuffer = new Uint8Array(CALL_ABS_SIZE);
      writeCallAbs(callBuffer, 0, destination);
      copySource = callBuffer;
      copySize = CALL_ABS_SIZE;
    } else if ((hs.opcode & 0xfd) === 0xe9) {
      // Direct relative JMP (EB or E9) → JMP_ABS
      let destination = oldInstructionAddress + BigInt(hs.length);
      if (hs.opcode === 0xeb) {
        destination += BigInt(toSigned8(hs.immediate8));
      } else {
        destination += BigInt(toSigned32(hs.immediate32));
      }

      if (destination >= targetAddress && destination < targetAddress + BigInt(JMP_REL_SIZE)) {
        // Internal jump — copy as-is
        if (jumpDestination < destination) jumpDestination = destination;
        copySource = targetBytes.subarray(oldPosition, oldPosition + hs.length);
        copySize = hs.length;
      } else {
        const jmpBuffer = new Uint8Array(JMP_ABS_SIZE);
        writeJmpAbs(jmpBuffer, 0, destination);
        copySource = jmpBuffer;
        copySize = JMP_ABS_SIZE;
        finished = oldInstructionAddress >= jumpDestination;
      }
    } else if ((hs.opcode & 0xf0) === 0x70 || (hs.opcode & 0xfc) === 0xe0 || (hs.opcode2 & 0xf0) === 0x80) {
      // Direct relative Jcc / LOOP / JECXZ → JCC_ABS
      let destination = oldInstructionAddress + BigInt(hs.length);
      if ((hs.opcode & 0xf0) === 0x70 || (hs.opcode & 0xfc) === 0xe0) {
        destination += BigInt(toSigned8(hs.immediate8));
      } else {
        destination += BigInt(toSigned32(hs.immediate32));
      }

      if (destination >= targetAddress && destination < targetAddress + BigInt(JMP_REL_SIZE)) {
        // Internal jump — copy as-is
        if (jumpDestination < destination) jumpDestination = destination;
        copySource = targetBytes.subarray(oldPosition, oldPosition + hs.length);
        copySize = hs.length;
      } else if ((hs.opcode & 0xfc) === 0xe0) {
        // LOOPNZ/LOOPZ/LOOP/JCXZ/JECXZ to outside — unsupported
        return null;
      } else {
        const condition = (hs.opcode !== 0x0f ? hs.opcode : hs.opcode2) & 0x0f;
        const jccBuffer = new Uint8Array(JCC_ABS_SIZE);
        writeJccAbs(jccBuffer, 0, condition, destination);
        copySource = jccBuffer;
        copySize = JCC_ABS_SIZE;
      }
    } else if ((hs.opcode & 0xfe) === 0xc2) {
      // RET (C2 or C3)
      finished = oldInstructionAddress >= jumpDestination;
      copySource = targetBytes.subarray(oldPosition, oldPosition + hs.length);
      copySize = hs.length;
    } else {
      // Simple instruction — copy as-is
      copySource = targetBytes.subarray(oldPosition, oldPosition + hs.length);
      copySize = hs.length;
    }

    // Can't alter instruction length inside a branch
    if (oldInstructionAddress < jumpDestination && copySize !== hs.length) return null;

    if (newPosition + copySize > TRAMPOLINE_MAX_SIZE) return null;
    if (instructionCount >= MAX_INSTRUCTION_BOUNDARIES) return null;

    oldInstructionPointers[instructionCount] = oldPosition;
    newInstructionPointers[instructionCount] = newPosition;
    instructionCount++;

    trampolineBuffer.set(copySource.subarray(0, copySize), newPosition);
    newPosition += copySize;
    oldPosition += hs.length;
  } while (!finished);

  // Check if we have enough space for the JMP_REL patch at the target
  if (oldPosition < JMP_REL_SIZE) {
    const paddingNeeded = JMP_REL_SIZE - oldPosition;
    if (!isCodePadding(targetBytes, oldPosition, paddingNeeded)) {
      if (oldPosition < JMP_REL_SHORT_SIZE) {
        const shortPaddingNeeded = JMP_REL_SHORT_SIZE - oldPosition;
        if (!isCodePadding(targetBytes, oldPosition, shortPaddingNeeded)) return null;
      }

      const aboveAddress = targetAddress - BigInt(JMP_REL_SIZE);
      if (!isExecutableAddress(aboveAddress)) return null;

      const aboveBytes = readBytes(aboveAddress, JMP_REL_SIZE);
      if (!isCodePadding(aboveBytes, 0, JMP_REL_SIZE)) return null;

      patchAbove = true;
    }
  }

  // Write relay function (JMP_ABS to detour) at end of trampoline
  const relayOffset = newPosition;
  writeJmpAbs(trampolineBuffer, relayOffset, detourAddress);
  const relayAddress = trampolineAddress + BigInt(relayOffset);

  // Copy assembled trampoline to allocated executable memory
  new Uint8Array(toArrayBuffer(Number(trampolineAddress) as never, 0, MEMORY_SLOT_SIZE)).set(trampolineBuffer);

  return {
    instructionCount,
    newInstructionPointers,
    oldInstructionPointers,
    patchAbove,
    relayAddress,
  };
}
