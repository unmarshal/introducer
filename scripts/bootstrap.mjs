import { writeFileSync } from 'node:fs';
import { setTimeout } from 'node:timers/promises';
import { communityConfig } from './build.mjs';
import { CLIENT_ORIGIN, COORDINATOR_ORIGIN, STEWARD_ORIGIN } from '../sdk/http.mjs';
import { api, coordinatorEndpoint } from '../sdk/member.mjs';

const client = process.env.COORDINATOR_CLIENT_ORIGIN ?? CLIENT_ORIGIN;
const coordinator = process.env.COORDINATOR_URL ?? COORDINATOR_ORIGIN;
const stewards = process.env.STEWARD_ORIGIN ?? STEWARD_ORIGIN;

async function waitFor(url, type) {
  for (let attempt = 0; attempt < 100; attempt++) {
    try {
      const response = await fetch(url, { signal: AbortSignal.timeout(500) });
      if (response.ok && response.headers.get('Content-Type')?.includes(type)) return;
    } catch {
      // Services may still be opening their databases and binding ports.
    }
    await setTimeout(100);
  }
  throw new Error('Service did not become ready at ' + url);
}
if (process.argv[2] === '--pwa') {
  await waitFor(client, 'text/html');
} else {
  await Promise.all([
    waitFor(coordinatorEndpoint(coordinator, '/health'), 'application/json'),
    waitFor(stewards + '/api/health', 'application/json'),
  ]);
  let manifest = await api(coordinatorEndpoint(coordinator, '/manifest'), '');
  if (manifest.D !== process.env.DEPLOYMENT_ID) throw new Error('Unexpected Coordinator deployment');
  const directory = await api(stewards, '/api/directory/status');
  if (!manifest.active_epoch || manifest.active_epoch !== directory.active_epoch) {
    await api(stewards, '/api/stewards/open-epoch', { epoch: manifest.active_epoch ?? 1 });
    manifest = await api(coordinatorEndpoint(coordinator, '/manifest'), '');
  }
  const config = communityConfig(manifest, coordinator, stewards);
  writeFileSync(new URL('../pwa/dist/community.json', import.meta.url), JSON.stringify(config, null, 2) + '\n');
}
