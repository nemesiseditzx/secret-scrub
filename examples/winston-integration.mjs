// Winston integration that redacts secrets before formatting and transport output.
// Run: npm install winston && node examples/winston-integration.mjs
//
// In your own app, replace '../src/index.js' with 'secret-scrub'.
import { createLogger, format, transports } from 'winston';
import { createScrubber } from '../src/index.js';

const scrubber = createScrubber();

// Place this formatter first so downstream formatters (timestamp, json, printf)
// only ever see redacted values. Copy back Winston's Symbol keys (level, message,
// splat, etc.) because redactObject returns a plain object with string keys only.
const scrubFormat = format((info) => {
  const safe = scrubber.redactObject(info);
  for (const sym of Object.getOwnPropertySymbols(info)) {
    safe[sym] = info[sym];
  }
  return safe;
});

export const logger = createLogger({
  level: 'info',
  format: format.combine(
    scrubFormat(),
    format.timestamp(),
    format.json(),
  ),
  transports: [new transports.Console()],
});

// Demo log calls (obviously fake credentials for demonstration)
const fakeGithubToken = 'ghp_Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78';

logger.info('request completed', {
  user: 'alice',
  password: 'fake-password-12345',
  note: `upstream rejected ${fakeGithubToken}`,
});

logger.error(`auth failed with ${fakeGithubToken}`);
