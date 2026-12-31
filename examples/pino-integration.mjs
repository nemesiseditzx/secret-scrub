// Pino integration that redacts secrets before serialization.
// Run: npm install pino && node examples/pino-integration.mjs
//
// In your own app, replace '../src/index.js' with 'secret-scrub'.
import pino from 'pino';
import { createScrubber } from '../src/index.js';

const scrubber = createScrubber();

export const logger = pino({
  formatters: {
    log(obj) {
      return scrubber.redactObject(obj);
    },
  },
});

// Demo log calls (obviously fake credentials for demonstration)
const fakeGithubToken = 'ghp_Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78';

logger.info(
  {
    user: 'alice',
    apiKey: 'fake-api-key-value-12345',
    note: `upstream rejected ${fakeGithubToken}`,
  },
  'request completed',
);

logger.error(
  {
    err: new Error(`auth failed with ${fakeGithubToken}`),
  },
  'upstream call failed',
);
