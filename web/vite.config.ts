import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The console serves dist/ itself (embedded in the binary), same origin as the API.
export default defineConfig({
  plugins: [react()],
  build: { outDir: "dist", sourcemap: false, assetsInlineLimit: 0 },
});
