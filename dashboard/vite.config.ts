import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": "http://localhost:9090",
      "/metrics": "http://localhost:9090",
    },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    rollupOptions: {
      output: {
        manualChunks: {
          "world-atlas": ["world-atlas/countries-110m.json"],
          recharts: ["recharts"],
        },
      },
    },
  },
});
