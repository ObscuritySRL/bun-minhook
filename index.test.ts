import { afterEach, describe, expect, test } from 'bun:test';
import { Status, applyQueued, createHook, createHookApi, disableHook, enableHook, initialize, queueDisableHook, queueEnableHook, removeHook, statusToString, uninitialize } from './index.ts';
import { getIsInitialized, resetHooks, setIsInitialized } from './hook.ts';

afterEach(() => {
  if (getIsInitialized()) {
    uninitialize();
  }
  resetHooks();
  setIsInitialized(false);
});

describe('index exports', () => {
  test('re-exports Status enum', () => {
    expect(Status.Ok).toBe(0);
    expect(Status.NotInitialized).toBe(2);
  });

  test('re-exports statusToString', () => {
    expect(statusToString(Status.Ok)).toBe('Ok');
  });

  test('exports all public API functions', () => {
    expect(typeof applyQueued).toBe('function');
    expect(typeof createHook).toBe('function');
    expect(typeof createHookApi).toBe('function');
    expect(typeof disableHook).toBe('function');
    expect(typeof enableHook).toBe('function');
    expect(typeof initialize).toBe('function');
    expect(typeof queueDisableHook).toBe('function');
    expect(typeof queueEnableHook).toBe('function');
    expect(typeof removeHook).toBe('function');
    expect(typeof uninitialize).toBe('function');
  });
});

describe('stub return values', () => {
  test('initialize() returns Ok', () => {
    expect(initialize()).toBe(Status.Ok);
  });

  test('uninitialize() returns NotInitialized when not initialized', () => {
    expect(uninitialize()).toBe(Status.NotInitialized);
  });

  test('createHook() returns NotInitialized with null original', () => {
    const result = createHook(0n, 0n);
    expect(result.status).toBe(Status.NotInitialized);
    expect(result.original).toBeNull();
  });

  test('createHookApi() returns NotInitialized when not initialized', () => {
    const result = createHookApi('kernel32.dll', 'GetTickCount64', 0n);
    expect(result.status).toBe(Status.NotInitialized);
    expect(result.original).toBeNull();
    // target is resolved before createHook is called, so it's non-null for valid modules
    expect(result.target).not.toBeNull();
  });

  test('enableHook() returns NotInitialized', () => {
    expect(enableHook(0n)).toBe(Status.NotInitialized);
    expect(enableHook(null)).toBe(Status.NotInitialized);
  });

  test('disableHook() returns NotInitialized', () => {
    expect(disableHook(0n)).toBe(Status.NotInitialized);
    expect(disableHook(null)).toBe(Status.NotInitialized);
  });

  test('removeHook() returns NotInitialized', () => {
    expect(removeHook(0n)).toBe(Status.NotInitialized);
  });

  test('queueEnableHook() returns NotInitialized', () => {
    expect(queueEnableHook(0n)).toBe(Status.NotInitialized);
    expect(queueEnableHook(null)).toBe(Status.NotInitialized);
  });

  test('queueDisableHook() returns NotInitialized', () => {
    expect(queueDisableHook(0n)).toBe(Status.NotInitialized);
    expect(queueDisableHook(null)).toBe(Status.NotInitialized);
  });

  test('applyQueued() returns NotInitialized', () => {
    expect(applyQueued()).toBe(Status.NotInitialized);
  });
});
