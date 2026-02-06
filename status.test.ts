import { describe, expect, test } from 'bun:test';
import { Status, statusToString } from './status.ts';

describe('Status', () => {
  test('enum values match MinHook MH_STATUS codes', () => {
    expect(Status.Ok).toBe(0);
    expect(Status.Unknown).toBe(-1);
    expect(Status.AlreadyInitialized).toBe(1);
    expect(Status.NotInitialized).toBe(2);
    expect(Status.AlreadyCreated).toBe(3);
    expect(Status.NotCreated).toBe(4);
    expect(Status.Enabled).toBe(5);
    expect(Status.Disabled).toBe(6);
    expect(Status.NotExecutable).toBe(7);
    expect(Status.UnsupportedFunction).toBe(8);
    expect(Status.MemoryAlloc).toBe(9);
    expect(Status.MemoryProtect).toBe(10);
    expect(Status.ModuleNotFound).toBe(11);
    expect(Status.FunctionNotFound).toBe(12);
  });
});

describe('statusToString', () => {
  test('returns descriptive string for each status', () => {
    expect(statusToString(Status.Ok)).toBe('Ok');
    expect(statusToString(Status.Unknown)).toBe('Unknown');
    expect(statusToString(Status.AlreadyInitialized)).toBe('Already initialized');
    expect(statusToString(Status.NotInitialized)).toBe('Not initialized');
    expect(statusToString(Status.AlreadyCreated)).toBe('Already created');
    expect(statusToString(Status.NotCreated)).toBe('Not created');
    expect(statusToString(Status.Enabled)).toBe('Enabled');
    expect(statusToString(Status.Disabled)).toBe('Disabled');
    expect(statusToString(Status.NotExecutable)).toBe('Not executable');
    expect(statusToString(Status.UnsupportedFunction)).toBe('Unsupported function');
    expect(statusToString(Status.MemoryAlloc)).toBe('Memory allocation failed');
    expect(statusToString(Status.MemoryProtect)).toBe('Memory protection failed');
    expect(statusToString(Status.ModuleNotFound)).toBe('Module not found');
    expect(statusToString(Status.FunctionNotFound)).toBe('Function not found');
  });

  test("returns 'Unknown' for invalid status values", () => {
    expect(statusToString(99 as Status)).toBe('Unknown');
    expect(statusToString(-99 as Status)).toBe('Unknown');
  });
});
