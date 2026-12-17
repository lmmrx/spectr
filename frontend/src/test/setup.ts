import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterEach, beforeEach, vi } from "vitest";
import { resetSession } from "../api";

// React Flow needs these browser APIs, which jsdom lacks.
class ResizeObserverMock {
  observe() {}
  unobserve() {}
  disconnect() {}
}
globalThis.ResizeObserver ??= ResizeObserverMock as unknown as typeof ResizeObserver;
if (!("DOMMatrixReadOnly" in globalThis)) {
  // @ts-expect-error minimal stub
  globalThis.DOMMatrixReadOnly = class {
    m22 = 1;
    constructor() {}
  };
}

beforeEach(() => {
  resetSession();
  window.location.hash = "";
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});
