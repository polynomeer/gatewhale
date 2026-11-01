import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

// The control plane serves the built UI under /ui/ on the same origin as
// the management API (ADR019).
export default defineConfig({
  base: "/ui/",
  plugins: [react()],
  build: {
    outDir: "dist",
    sourcemap: false,
    // Never inline assets as data: URIs; the CSP allows fonts and images
    // from this origin only (ADR029).
    assetsInlineLimit: 0,
  },
  test: {
    environment: "jsdom",
  },
});
