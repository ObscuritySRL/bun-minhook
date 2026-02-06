import { afterEach, describe, expect, test } from 'bun:test';

import { initialize, uninitialize } from './index.ts';
import { getIsInitialized, resetHooks, setIsInitialized } from './hook.ts';
import { Status } from './status.ts';

afterEach(() => {
  // Ensure clean state between tests
  if (getIsInitialized()) {
    uninitialize();
  }
  resetHooks();
  setIsInitialized(false);
});

describe('initialize', () => {
  test('returns Ok on first call', () => {
    expect(initialize()).toBe(Status.Ok);
  });

  test('sets isInitialized to true', () => {
    initialize();
    expect(getIsInitialized()).toBe(true);
  });

  test('returns AlreadyInitialized on second call', () => {
    initialize();
    expect(initialize()).toBe(Status.AlreadyInitialized);
  });
});

describe('uninitialize', () => {
  test('returns NotInitialized when not initialized', () => {
    expect(uninitialize()).toBe(Status.NotInitialized);
  });

  test('returns Ok after initialize', () => {
    initialize();
    expect(uninitialize()).toBe(Status.Ok);
  });

  test('sets isInitialized to false', () => {
    initialize();
    uninitialize();
    expect(getIsInitialized()).toBe(false);
  });

  test('allows re-initialization after uninitialize', () => {
    initialize();
    uninitialize();
    expect(initialize()).toBe(Status.Ok);
    expect(getIsInitialized()).toBe(true);
  });
});

describe('lifecycle', () => {
  test('multiple init/uninit cycles', () => {
    for (let i = 0; i < 3; i++) {
      expect(initialize()).toBe(Status.Ok);
      expect(uninitialize()).toBe(Status.Ok);
    }
  });

  test('uninitialize after uninitialize returns NotInitialized', () => {
    initialize();
    uninitialize();
    expect(uninitialize()).toBe(Status.NotInitialized);
  });
});
