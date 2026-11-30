import { defineConfig } from "vite";
export default defineConfig(({ mode }) => ({
  root: "web",
  build: { outDir: mode === "test" ? "../test-dist" : "../dist", emptyOutDir: true, target: "es2022",
    rollupOptions: { input: mode === "test" ? ["web/index.html", "web/test.html"] : "web/index.html" } }
}));
