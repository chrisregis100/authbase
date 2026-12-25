import { defineConfig, globalIgnores } from 'eslint/config';

import base from './eslint/base.js';

export default defineConfig(globalIgnores(['test/fixtures/**']), base);
