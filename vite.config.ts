/// <reference types="vitest/config" />
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import wasm from "vite-plugin-wasm";

function pagesBase(): string {
  const env = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env;
  const base = env?.BASE_PATH;
  if (!base || base === "/") return "/";
  return base.endsWith("/") ? base : `${base}/`;
}

export default defineConfig({
  // GitHub Pages project sites are served from /<repo>/. Leave BASE_PATH unset for local builds.
  base: pagesBase(),
  plugins: [wasm(), react()],
  build: { target: "es2022" },
  worker: {
    format: "es",
    plugins: () => [wasm()],
  },
  test: {
    environment: "node",
    testTimeout: 180000,
    include: ["tests/**/*.test.ts", "src/**/*.test.ts"],
  },
});
