import { defineConfig } from 'vitest/config';
import path from 'path';

export default defineConfig({
  // Next preserves JSX for its compiler; the test runner must transform it itself.
  oxc: { jsx: { runtime: "automatic" } },
  test: {
    // Pick up both standard *.test.ts files AND our verify_*.ts verification suites
    include: [
      'src/**/*.{test,spec}.ts',
      'src/**/*.{test,spec}.tsx',
      'src/**/verify_*.ts',
    ],
    environment: 'node',
    globals: false,
    alias: {
      '@': path.resolve(__dirname, './src'),
    },
  },
  resolve: {
    alias: {
      '@': path.resolve(__dirname, './src'),
    },
  },
});
