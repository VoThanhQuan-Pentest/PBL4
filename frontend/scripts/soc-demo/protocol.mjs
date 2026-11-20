import { open } from 'node:fs/promises';
import { constants } from 'node:fs';
import { StringDecoder } from 'node:string_decoder';
export const decoyRoutes = Object.freeze({
  ADMIN_BACKUP: '/api/demo/decoy-admin-backup',
  SERVER_CONFIG: '/api/demo/decoy-server-config',
  INTERNAL_EXPORT: '/api/demo/decoy-internal-export'
});
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const keys = (value, allowed) => object(value) && Object.keys(value).every(key => allowed.includes(key));
export function validateCommand(value) {
  if (!object(value)) throw Error('COMMAND_INVALID');
  if (value.type === 'init' && keys(value,['type','credential_file','scenario','decoy_id'])
      && (value.scenario === 'AUTO_IP_BLOCK' ? (value.decoy_id === undefined || value.decoy_id === '')
          : (value.decoy_id === undefined || Object.hasOwn(decoyRoutes, value.decoy_id)))
      && typeof value.credential_file === 'string' && value.credential_file.startsWith('/')
      && value.credential_file.length <= 4096 && ['SESSION_REVOKE','AUTO_SESSION_REVOKE','AUTO_IP_BLOCK','GUEST'].includes(value.scenario)) return value;
  if (value.type === 'request' && keys(value,['type','kind','context','nonce'])
      && ['BASELINE','DECOY','AFTER_RESPONSE'].includes(value.kind)
      && ['A1','A2','B1','GUEST'].includes(value.context) && /^[0-9a-f]{64}$/.test(value.nonce ?? '')
      && (value.kind !== 'DECOY' || ['A1','GUEST'].includes(value.context))
      && (value.context !== 'GUEST' || value.kind === 'DECOY')) return value;
  if (value.type === 'stop' && keys(value,['type'])) return value;
  throw Error('COMMAND_INVALID');
}
export async function* readCommands(input) {
  const decoder = new StringDecoder('utf8'); let pending = '';
  for await (const chunk of input) {
    pending += decoder.write(chunk);
    let newline;
    while ((newline = pending.indexOf('\n')) !== -1) {
      if (newline > 8192) throw Error('IPC_BUDGET');
      yield validateCommand(JSON.parse(pending.slice(0,newline)));
      pending = pending.slice(newline+1);
    }
    if (pending.length > 8192) throw Error('IPC_BUDGET');
  }
  pending += decoder.end(); if (pending.trim()) throw Error('IPC_TRUNCATED');
}
export function validateFixture(config) {
  if (!keys(config,['origin','A','B']) || typeof config.origin !== 'string') throw Error('FIXTURE_CONFIG_INVALID');
  const url = new URL(config.origin);
  if (url.origin !== 'https://app.flarefitness.site' && !(url.protocol === 'http:' && url.hostname === '127.0.0.1'))
    throw Error('TARGET_NOT_ALLOWED');
  if (url.pathname !== '/' || url.search || url.hash || url.username || url.password) throw Error('TARGET_NOT_ALLOWED');
  for (const key of ['A','B']) {
    if (!keys(config[key],['username','password']) || typeof config[key].username !== 'string'
        || typeof config[key].password !== 'string' || config[key].username.length < 1 || config[key].username.length > 100
        || config[key].password.length < 1 || config[key].password.length > 128) throw Error('FIXTURE_CONFIG_INVALID');
  }
  if (config.A.username === config.B.username) throw Error('TWO_ACCOUNTS_REQUIRED');
  return config;
}
export async function readFixtureFile(file) {
  if (typeof file !== 'string' || !file.startsWith('/')) throw Error('PRIVATE_CREDENTIAL_FILE_REQUIRED');
  const handle = await open(file,constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const info = await handle.stat();
    if (!info.isFile() || (info.mode & 0o777) !== 0o600 || info.uid !== process.getuid() || info.size > 4096)
      throw Error('PRIVATE_CREDENTIAL_FILE_REQUIRED');
    const buffer = Buffer.alloc(4097); const { bytesRead } = await handle.read(buffer,0,buffer.length,0);
    if (bytesRead > 4096) throw Error('PRIVATE_CREDENTIAL_FILE_REQUIRED');
    return validateFixture(JSON.parse(buffer.subarray(0,bytesRead).toString('utf8')));
  } finally { await handle.close(); }
}
