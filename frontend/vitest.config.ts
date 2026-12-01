import { defineConfig, mergeConfig } from 'vitest/config'

import viteConfig from './vite.config'

// Reuses everything from vite.config.ts (React and Tailwind plugins) and only
// adds the test settings, so vite.config.ts doesn't need to know about tests.
export default mergeConfig(
  viteConfig,
  defineConfig({
    test: {
      environment: 'jsdom',
      setupFiles: './tests/setup.ts',
      include: ['tests/**/*.test.{ts,tsx}'],
    },
  }),
)
