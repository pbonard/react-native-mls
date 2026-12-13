import type * as Bindings from './generated/react_native_mls';

export type NativeBindings = typeof Bindings;

let bindings: NativeBindings | undefined;
let loadError: unknown;

const NOT_LINKED =
  "react-native-mls: the native module is not available. It does not run in Expo Go: create a development build (npx expo run:ios / run:android or EAS Build) after adding 'react-native-mls' to your app config plugins. In a bare React Native app, rebuild the app after installing (cd ios && pod install). The New Architecture must be enabled.";

/**
 * Load the generated bindings on first use, so that importing the package
 * never throws (for example while an Expo Go user reads the error screen).
 */
export function getBindings(): NativeBindings {
  if (bindings) return bindings;
  if (loadError) throw notLinkedError(loadError);
  try {
    bindings = require('./generated').default
      .react_native_mls as NativeBindings;
    return bindings;
  } catch (e) {
    loadError = e;
    throw notLinkedError(e);
  }
}

/** True when the native module is linked and loads. */
export function isAvailable(): boolean {
  try {
    getBindings();
    return true;
  } catch {
    return false;
  }
}

function notLinkedError(cause: unknown): Error {
  const err = new Error(NOT_LINKED);
  (err as Error & { cause?: unknown }).cause = cause;
  return err;
}

/** For tests: use bindings loaded some other way (e.g. Node N-API). */
export function __setBindingsForTesting(b: NativeBindings | undefined): void {
  bindings = b;
  loadError = undefined;
}
