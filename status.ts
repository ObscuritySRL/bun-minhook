export const enum Status {
  AlreadyCreated = 3,
  AlreadyInitialized = 1,
  Disabled = 6,
  Enabled = 5,
  FunctionNotFound = 12,
  MemoryAlloc = 9,
  MemoryProtect = 10,
  ModuleNotFound = 11,
  NotCreated = 4,
  NotExecutable = 7,
  NotInitialized = 2,
  Ok = 0,
  Unknown = -1,
  UnsupportedFunction = 8,
}

const statusStrings: Record<number, string> = {
  [Status.AlreadyCreated]: 'Already created',
  [Status.AlreadyInitialized]: 'Already initialized',
  [Status.Disabled]: 'Disabled',
  [Status.Enabled]: 'Enabled',
  [Status.FunctionNotFound]: 'Function not found',
  [Status.MemoryAlloc]: 'Memory allocation failed',
  [Status.MemoryProtect]: 'Memory protection failed',
  [Status.ModuleNotFound]: 'Module not found',
  [Status.NotCreated]: 'Not created',
  [Status.NotExecutable]: 'Not executable',
  [Status.NotInitialized]: 'Not initialized',
  [Status.Ok]: 'Ok',
  [Status.Unknown]: 'Unknown',
  [Status.UnsupportedFunction]: 'Unsupported function',
};

export function statusToString(status: Status): string {
  return statusStrings[status] ?? 'Unknown';
}
