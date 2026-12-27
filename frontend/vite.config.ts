import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

const backend = process.env.VITE_BACKEND_ORIGIN ?? "http://localhost:8000";

const proxy = {
  "/api": { target: backend, changeOrigin: true },
  "/ws": { target: backend, changeOrigin: true, ws: true },
};

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: { port: 5173, proxy },
  preview: { port: 4173, proxy },
  test: { include: ["src/**/*.test.ts"] },
});
