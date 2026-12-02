import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [react()],
  // Logic tests run in node (default); component tests opt into jsdom with
  // `// @vitest-environment jsdom` at the top of the file.
  test: { environment: "node", globals: true, setupFiles: ["./src/test/setup.ts"] },
});
