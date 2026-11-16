// Moving key shares from an old iPhone to a new one, the share inventory, and re-saving a login whose share is gone.
import test from 'node:test';
import assert from 'node:assert/strict';
import { startDaemon, rpc, mockExtension, pairedPhone, seal, b64 } from './helpers.mjs';
import { open } from '../daemon/crypto.mjs';

const unb64 = (s) => Buffer.from(s, 'base64');

async function loginExt(d, signed) {
  return mockExtension(d.daemon.sockFile, {
    tab_info: async () => ({ url: 'https://www.example.com/login' }),
    probe: async () => ({ url: 'https://www.example.com/login', has_password: !signed.v, captcha: false }),
    fill_credentials: async () => { signed.v = true; return { submitted: true }; },
    reload: async () => ({}),
  });
}

test('transfer: old phone seals its shares to the new phone; the Mac only relays them', async () => {
  const d = await startDaemon();
  try {
    const oldPhone = await pairedPhone(d);
    const a = await oldPhone.enroll({ domain: 'example.com', username: 'u', password: 'p' });
    const b = await oldPhone.enroll({ domain: 'example.org', username: 'u2', password: 'p2' });
    const newPhone = await pairedPhone(d); // re-pair replaces the old phone
    assert.equal((await oldPhone.req('GET', '/v1/records')).status, 401);

    const t = (await newPhone.req('POST', '/v1/transfer', {})).json;
    assert.ok(t.transfer_id && t.token);
    assert.deepEqual((await newPhone.req('GET', `/v1/transfer/${t.transfer_id}`)).json, { state: 'waiting' });

    const item = (rid, P) => ({ record_id: rid, sealed: seal(newPhone.agree.pub, Buffer.from(JSON.stringify({ share: b64(P), username: 'u' })), 'transfer|' + rid) });
    const items = [item(a.record_id, oldPhone.shares.get(a.record_id)), item(b.record_id, oldPhone.shares.get(b.record_id)), item('gone-record', Buffer.alloc(32))];
    const post = (body) => oldPhone.raw('POST', `/v1/transfer/${t.transfer_id}/items`, Buffer.from(JSON.stringify(body)), {});
    assert.equal((await post({ token: Buffer.alloc(16).toString('base64url'), items })).status, 403);
    const ok = await post({ token: t.token, items });
    assert.equal(ok.status, 200); assert.deepEqual(ok.json, { accepted: 2, skipped: 1 });
    assert.equal((await post({ token: t.token, items })).status, 409);

    const got = (await newPhone.req('GET', `/v1/transfer/${t.transfer_id}`)).json;
    assert.equal(got.state, 'ready');
    assert.deepEqual(got.items.map((i) => i.domain).sort(), ['example.com', 'example.org']);
    for (const it of got.items) {
      const plain = JSON.parse(open(newPhone.agree.priv, newPhone.agree.pub, it.sealed, 'transfer|' + it.record_id).toString('utf8'));
      newPhone.shares.set(it.record_id, unb64(plain.share));
    }
    assert.equal((await newPhone.req('GET', `/v1/transfer/${t.transfer_id}`)).status, 404); // one-shot

    // the moved share logs in
    const signed = { v: false };
    const ext = await loginExt(d, signed);
    const login = rpc(d.daemon.sockFile, { op: 'request_login', domain: 'example.com', tab_id: 1, task: 't' });
    const [req] = await newPhone.waitPending(1);
    assert.equal((await newPhone.approve(req)).status, 200);
    assert.equal((await login).status, 'signed_in');
    ext.close();
  } finally { await d.stop(); }
});

test('inventory: status lists stored domains whose share is not on the phone', async () => {
  const d = await startDaemon();
  try {
    const phone = await pairedPhone(d);
    const a = await phone.enroll({ domain: 'example.com', username: 'u', password: 'p' });
    await phone.enroll({ domain: 'example.org', username: 'u', password: 'p' });
    assert.equal((await rpc(d.daemon.sockFile, { op: 'status' })).phone_missing, undefined); // unknown until reported
    assert.equal((await phone.req('POST', '/v1/inventory', { record_ids: [a.record_id] })).status, 200);
    assert.deepEqual((await rpc(d.daemon.sockFile, { op: 'status' })).phone_missing, ['example.org']);
    assert.equal((await phone.req('POST', '/v1/inventory', { record_ids: 'x' })).status, 400);
  } finally { await d.stop(); }
});

test('re-save: a normal login request can be approved with a newly enrolled record for the same domain', async () => {
  const d = await startDaemon();
  try {
    const phone = await pairedPhone(d);
    const old = await phone.enroll({ domain: 'example.com', username: 'u', password: 'p' });
    const other = await phone.enroll({ domain: 'example.org', username: 'u', password: 'p' });
    phone.shares.delete(old.record_id); // the share was lost with the old phone
    const signed = { v: false };
    const ext = await loginExt(d, signed);
    const login = rpc(d.daemon.sockFile, { op: 'request_login', domain: 'example.com', tab_id: 1, task: 't' });
    const [req] = await phone.waitPending(1);
    assert.equal(req.record_id, old.record_id); assert.equal(req.needs_enroll, false);
    // a record for another domain is refused
    const bad = seal(phone.macPub, phone.shares.get(other.record_id), req.id);
    assert.equal((await phone.req('POST', '/v1/approve', { request_id: req.id, decision: 'approve', record_id: other.record_id, sealed_share: bad })).status, 400);
    const fresh = await phone.enroll({ domain: 'example.com', username: 'u', password: 'p' });
    assert.equal((await phone.approve({ ...req, record_id: fresh.record_id })).status, 200);
    assert.equal((await login).status, 'signed_in');
    ext.close();
  } finally { await d.stop(); }
});
