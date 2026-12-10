/// <reference types="vitest/config" />
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// En-têtes de sécurité appliqués par `npm run preview` (build de production servi en local).
// Les mêmes seront posés par nginx dans l'image Docker (phase 5).
// Pas de CSP en `npm run dev` : le rechargement à chaud de Vite injecte des scripts inline.
const SECURITY_HEADERS = {
  "Content-Security-Policy": [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self' data:",
    "connect-src 'self'",
    "font-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join("; "),
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
};

const API = "http://127.0.0.1:8000";

export default defineConfig({
  plugins: [react()],
  server: {
    host: "127.0.0.1",
    proxy: { "/api": API, "/health": API },
  },
  preview: {
    host: "127.0.0.1",
    headers: SECURITY_HEADERS,
    proxy: { "/api": API, "/health": API },
  },
  build: {
    sourcemap: false, // pas de code source exposé en production
  },
  test: {
    environment: "jsdom",
    setupFiles: ["./src/test/setup.ts"],
  },
});
