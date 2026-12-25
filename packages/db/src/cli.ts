import { resolveCliConfig } from './cli-config.js';
import { applyMigrations, resetDatabase } from './migrate.js';
import { applyDevelopmentSeed } from './seed.js';

const result = resolveCliConfig(process.argv.slice(2), process.env);

if (!result.ok) {
  console.error(result.message);
  process.exitCode = 1;
} else {
  const { command, client, target } = result.config;
  try {
    if (command === 'reset') {
      console.log(`Resetting ${target}: dropping every object, then applying all migrations`);
      await resetDatabase(client);
    } else if (command === 'seed') {
      console.log(`Seeding development data into ${target}`);
      await applyDevelopmentSeed(client, process.env);
    } else {
      console.log(`Applying pending migrations to ${target}`);
      await applyMigrations(client);
    }
    console.log('Done');
  } catch (error) {
    console.error(error);
    process.exitCode = 1;
  }
}
