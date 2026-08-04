import 'dotenv/config';
import { loadConfig } from './config.js';
import { createRuntime } from './runtime.js';

const config = loadConfig();
const runtime = await createRuntime(config);
const server = runtime.app.listen(config.port, () => {
  console.log(`Google Drive Auditor Console: http://localhost:${config.port}`);
  console.log(`Provider: ${config.provider}; temporary Manager access: ${config.allowTemporaryManagerAccess ? 'enabled' : 'disabled'}`);
});

let shuttingDown = false;
async function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`${signal} received; revoking temporary access and stopping.`);
  server.close();
  const forceTimer = setTimeout(() => process.exit(1), 10_000);
  forceTimer.unref();
  await runtime.shutdown();
  clearTimeout(forceTimer);
  process.exit(0);
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));

process.on('unhandledRejection', (error) => {
  console.error('Unhandled rejection:', error);
});
