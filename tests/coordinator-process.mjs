import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';

export async function startCoordinator({ dataDir, D, clientOrigin, stewardOrigin, stewardPubkey, bind = '127.0.0.1:0' }) {
  const binary = process.env.PROXENY_COORDINATOR_BIN
    ?? fileURLToPath(new URL('../target/debug/proxeny-coordinator', import.meta.url));
  const child = spawn(binary, ['serve', '--data-dir', dataDir, '--deployment', D,
    '--client-origin', clientOrigin, '--steward-origin', stewardOrigin,
    '--steward-pubkey', stewardPubkey, '--bind', bind], { stdio: ['ignore', 'pipe', 'pipe'] });
  const exited = once(child, 'exit');
  // Retain an error handler even if spawning fails before readiness.
  exited.catch(() => {});
  const stopOnExit = () => child.kill('SIGTERM');
  process.once('exit', stopOnExit);
  let output = '';
  child.stderr.on('data', bytes => { output += bytes; process.stderr.write(bytes); });
  let walKeeper;
  try {
    const url = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('Coordinator startup timed out: ' + output)), 10000);
      child.once('error', error => { clearTimeout(timer); reject(error); });
      child.once('exit', code => {
        clearTimeout(timer);
        reject(new Error('Coordinator exited with ' + code + ': ' + output));
      });
      child.stdout.on('data', bytes => {
        output += bytes;
        const ready = output.match(/Coordinator ready at (http:\/\/127\.0\.0\.1:\d+)/u);
        if (ready) { clearTimeout(timer); resolve(ready[1]); }
      });
    });
    // Keep the WAL on disk between Rust requests so privacy checks inspect its bytes.
    // Queries use separate short-lived connections to avoid retaining a read snapshot.
    walKeeper = new DatabaseSync(join(dataDir, 'coordinator.sqlite'));
    walKeeper.exec('PRAGMA journal_mode = WAL');
    const withDatabase = work => {
      const db = new DatabaseSync(join(dataDir, 'coordinator.sqlite'));
      try {
        db.exec('PRAGMA busy_timeout = 5000');
        return work(db);
      } finally {
        // Each inspection must observe the subprocess's latest committed state.
        db.close();
      }
    };
    return {
      url,
      query: (sql, ...parameters) => withDatabase(db => db.prepare(sql).get(...parameters)),
      async close() {
        child.kill('SIGTERM');
        await exited;
        walKeeper.close();
        process.removeListener('exit', stopOnExit);
      },
    };
  } catch (error) {
    child.kill('SIGTERM');
    await exited.catch(() => {});
    walKeeper?.close();
    process.removeListener('exit', stopOnExit);
    throw error;
  }
}
