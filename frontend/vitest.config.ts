import { defineConfig, mergeConfig } from 'vitest/config'

import viteConfig from './vite.config'

// Reuses everything from vite.config.ts and adds the test settings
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
