import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Readable } from 'node:stream';
import { mkdtemp, writeFile, chmod, symlink, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { validateCommand, validateFixture, readFixtureFile, readCommands } from './protocol.mjs';
const fixture = () => ({origin:'https://app.flarefitness.site',A:{username:'fixture_a',password:'fixture-password-a'},B:{username:'fixture_b',password:'fixture-password-b'}});
test('only fixed browser operations are accepted; SOC credentials cannot enter IPC', () => {
  assert.throws(() => validateCommand({type:'request',kind:'DECOY',context:'A1',nonce:'a'.repeat(64),cookie:'SOC-SECRET'}));
  assert.throws(() => validateCommand({type:'request',kind:'DECOY',context:'B1',nonce:'a'.repeat(64)}));
  assert.throws(() => validateCommand({type:'request',kind:'BASELINE',context:'GUEST',nonce:'a'.repeat(64)}));
  assert.throws(() => validateCommand({type:'execute',command:'whoami'}));
  assert.equal(validateCommand({type:'request',kind:'AFTER_RESPONSE',context:'A1',nonce:'a'.repeat(64)}).context,'A1');
});
test('targets and two-account fixtures are fixed and bounded', () => {
  for (const origin of ['https://attacker.invalid','https://app.flarefitness.site/?token=x','https://user:password@app.flarefitness.site','http://169.254.169.254','file:///etc/passwd'])
    assert.throws(() => validateFixture({...fixture(),origin}));
  const duplicate=fixture();duplicate.B.username=duplicate.A.username;assert.throws(() => validateFixture(duplicate));
  assert.equal(validateFixture(fixture()).A.username,'fixture_a');
});
test('credential files are private, bounded and cannot be symlinks', async () => {
  const directory=await mkdtemp(join(tmpdir(),'soc-protocol-fixture-'));
  try {
    const file=join(directory,'accounts.json');await writeFile(file,JSON.stringify(fixture()),{mode:0o600});
    assert.equal((await readFixtureFile(file)).B.username,'fixture_b');
    await symlink(file,join(directory,'link'));await assert.rejects(readFixtureFile(join(directory,'link')));
    await chmod(file,0o644);await assert.rejects(readFixtureFile(file));
    await chmod(file,0o600);await writeFile(file,'x'.repeat(4097));await assert.rejects(readFixtureFile(file));
  } finally {await rm(directory,{recursive:true,force:true});}
});
test('IPC supports chunked Unicode and refuses oversized or truncated frames', async () => {
  const collect=async input => {const result=[];for await(const command of readCommands(input))result.push(command);return result;};
  const bytes=Buffer.from(JSON.stringify({type:'init',credential_file:'/private/tài-khoản.json',scenario:'GUEST'})+'\n');
  const result=await collect(Readable.from([bytes.subarray(0,55),bytes.subarray(55)]));assert.equal(result[0].scenario,'GUEST');
  await assert.rejects(collect(Readable.from([Buffer.from('x'.repeat(8193))])));
  await assert.rejects(collect(Readable.from([Buffer.from('{"type":"stop"}')])))
});
