import { resolveCliConfig } from './cli-config.js';
import { resetDatabase, runMigrations } from './migrate.js';

const result = resolveCliConfig(process.argv.slice(2), process.env);

if (!result.ok) {
  console.error(result.message);
  process.exitCode = 1;
} else {
  const { command, target, url } = result.config;
  try {
    if (command === 'reset') {
      console.log(`Resetting ${target}: dropping every object, then applying all migrations`);
      await resetDatabase(url);
    } else {
      console.log(`Applying pending migrations to ${target}`);
      await runMigrations(url);
    }
    console.log('Done');
  } catch (error) {
    console.error(error);
    process.exitCode = 1;
  }
}
