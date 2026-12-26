// マイカレの通知サーバー（Cloudflare Workers）
// マイカレから預かった「いつ・何を出すか」の一覧を見て、その時刻に通知を送る。
// 予定の中身は端末の中で暗号化されてから届くので、ここでは読めない。
import { DurableObject } from 'cloudflare:workers';

const enc = new TextEncoder();
const b64 = (buf) => {
  let s = '';
  for (const x of new Uint8Array(buf)) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};
const unb64 = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
const cat = (...a) => {
  const r = new Uint8Array(a.reduce((n, x) => n + x.length, 0));
  let o = 0;
  for (const x of a) {
    r.set(x, o);
    o += x.length;
  }
  return r;
};
const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
  'Access-Control-Max-Age': '86400',
};
const json = (o, status = 200) => Response.json(o, { status, headers: CORS });
const HOUR = 3600000;

// 通知を届けてくれる会社（Apple・Google・Mozilla・Microsoft）のアドレスだけ受け付ける
function okEndpoint(u) {
  try {
    const x = new URL(u);
    return (
      x.protocol === 'https:' &&
      /(^|\.)(push\.apple\.com|fcm\.googleapis\.com|push\.services\.mozilla\.com|notify\.windows\.com)$/.test(
        x.hostname
      )
    );
  } catch {
    return false;
  }
}

async function hkdf(salt, ikm, info, len) {
  const k = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(
    await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, k, len * 8)
  );
}
// Web Push の決まりどおりに暗号化する（RFC 8291）
export async function encryptPush(sub, text) {
  const ua = unb64(sub.keys.p256dh),
    auth = unb64(sub.keys.auth),
    salt = crypto.getRandomValues(new Uint8Array(16)),
    kp = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']),
    as = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey)),
    pub = await crypto.subtle.importKey('raw', ua, { name: 'ECDH', namedCurve: 'P-256' }, false, []),
    secret = new Uint8Array(
      await crypto.subtle.deriveBits({ name: 'ECDH', public: pub }, kp.privateKey, 256)
    ),
    ikm = await hkdf(auth, secret, cat(enc.encode('WebPush: info\0'), ua, as), 32),
    cek = await hkdf(salt, ikm, enc.encode('Content-Encoding: aes128gcm\0'), 16),
    iv = await hkdf(salt, ikm, enc.encode('Content-Encoding: nonce\0'), 12),
    key = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['encrypt']),
    body = new Uint8Array(
      await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, cat(enc.encode(text), new Uint8Array([2])))
    );
  return cat(salt, new Uint8Array([0, 0, 16, 0, as.length]), as, body);
}
// このサーバーの身分証明（VAPID）
export async function vapidHeader(keys, endpoint, site, now = Date.now()) {
  const head = b64(enc.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' }))),
    claim = b64(
      enc.encode(
        JSON.stringify({ aud: new URL(endpoint).origin, exp: Math.floor(now / 1000) + 12 * 3600, sub: site })
      )
    ),
    k = await crypto.subtle.importKey('jwk', keys.priv, { name: 'ECDSA', namedCurve: 'P-256' }, false, [
      'sign',
    ]),
    sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, k, enc.encode(head + '.' + claim));
  return `vapid t=${head}.${claim}.${b64(sig)}, k=${keys.pub}`;
}

export class Box extends DurableObject {
  // 身分証明の鍵は、初めて使うときに自動で作る
  async keys() {
    let k = await this.ctx.storage.get('vapid');
    if (!k) {
      const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
        'sign',
        'verify',
      ]);
      k = {
        pub: b64(await crypto.subtle.exportKey('raw', kp.publicKey)),
        priv: await crypto.subtle.exportKey('jwk', kp.privateKey),
      };
      await this.ctx.storage.put('vapid', k);
    }
    return k;
  }
  async pubKey() {
    return (await this.keys()).pub;
  }
  async save(id, sub, site, items) {
    const k = 'd:' + id,
      old = await this.ctx.storage.get(k),
      now = Date.now();
    if (!old && (await this.ctx.storage.list({ prefix: 'd:' })).size >= 20) return false;
    const sent = (old && old.sent) || [],
      due = ((old && old.items) || []).filter((x) => x.at <= now), // 今まさに送っている・送り直し中のもの
      keep = new Set([...sent, ...due.map((x) => x.k)]);
    await this.ctx.storage.put(k, {
      sub,
      site,
      sent,
      at: now,
      items: [...due, ...items.filter((x) => !keep.has(x.k))],
    });
    await this.plan();
    return true;
  }
  // いちばん近い通知の時刻に目覚ましをかける
  async plan() {
    let next = Infinity;
    for (const rec of (await this.ctx.storage.list({ prefix: 'd:' })).values())
      for (const x of rec.items || []) next = Math.min(next, x.retry || x.at);
    if (next === Infinity) await this.ctx.storage.deleteAlarm();
    else await this.ctx.storage.setAlarm(Math.max(next, Date.now() + 100));
  }
  async remove(id) {
    await this.ctx.storage.delete('d:' + id);
  }
  async push(id, rec, payload) {
    try {
      const r = await fetch(rec.sub.endpoint, {
        method: 'POST',
        headers: {
          TTL: '10800',
          Urgency: 'high',
          'Content-Type': 'application/octet-stream',
          'Content-Encoding': 'aes128gcm',
          Authorization: await vapidHeader(await this.keys(), rec.sub.endpoint, rec.site),
        },
        body: await encryptPush(rec.sub, JSON.stringify(payload)),
      });
      const why = r.ok ? '' : (await r.text()).slice(0, 200);
      if (r.status === 404 || r.status === 410) await this.remove(id); // もう使われていない端末
      if (!r.ok) console.error('push failed', r.status, why);
      return { ok: r.ok, status: r.status, why };
    } catch (e) {
      console.error('push error', String(e));
      return { ok: false, status: 0, why: String(e).slice(0, 200) };
    }
  }
  async test(id, payload) {
    const rec = await this.ctx.storage.get('d:' + id);
    return rec ? this.push(id, rec, payload) : { ok: false, status: 404, why: 'not registered' };
  }
  // 目覚ましの時刻になったら動く
  async alarm() {
    const now = Date.now();
    for (const [k, rec] of await this.ctx.storage.list({ prefix: 'd:' })) {
      const id = k.slice(2);
      if (now - rec.at > 200 * 24 * HOUR) {
        await this.remove(id); // 半年以上アプリを開いていない端末は片づける
        continue;
      }
      for (const x of rec.items || []) {
        if ((x.retry || x.at) > now) continue;
        const late = now - x.at > HOUR, // 1時間以上おくれたら、もう出さない
          r = late ? { ok: false } : await this.push(id, rec, { iv: x.iv, c: x.c }),
          cur = await this.ctx.storage.get(k); // 送っている間に予定が変わっていたら、そちらを残す
        if (!cur) break;
        const tries = (x.tries || 0) + 1;
        if (r.ok || late || tries >= 4) {
          cur.items = cur.items.filter((y) => y.k !== x.k);
          cur.sent = [...cur.sent, x.k].slice(-30);
        } else
          cur.items = cur.items.map((y) =>
            y.k === x.k ? { ...y, tries, retry: Date.now() + 5 * 60000 } : y
          ); // 5分後に送り直す
        await this.ctx.storage.put(k, cur);
      }
    }
    await this.plan();
  }
}

const okPayload = (p) =>
  p && typeof p.iv === 'string' && typeof p.c === 'string' && p.iv.length < 40 && p.c.length < 3000;

export default {
  async fetch(req, env) {
    if (req.method === 'OPTIONS') return new Response(null, { headers: CORS });
    const path = new URL(req.url).pathname,
      box = env.BOX.get(env.BOX.idFromName('main'));
    if (req.method === 'GET' && path === '/key')
      return json({ app: 'mycale-push', v: 2, key: await box.pubKey() });
    if (req.method === 'GET' && path === '/')
      return new Response(
        'マイカレの通知サーバーは動いています。このページのURLをマイカレに貼り付けてください。',
        {
          headers: { 'Content-Type': 'text/plain; charset=utf-8' },
        }
      );
    if (req.method !== 'POST') return json({ error: 'not found' }, 404);
    const text = await req.text();
    if (text.length > 1000000) return json({ error: 'too large' }, 413);
    let b;
    try {
      b = JSON.parse(text);
    } catch {
      return json({ error: 'bad json' }, 400);
    }
    if (!b || !/^[\w-]{30,60}$/.test(b.id || '')) return json({ error: 'bad id' }, 400);
    if (path === '/sync') {
      const s = b.sub;
      if (!s || !okEndpoint(s.endpoint) || !s.keys || !s.keys.p256dh || !s.keys.auth)
        return json({ error: 'bad subscription' }, 400);
      const items = (Array.isArray(b.items) ? b.items : [])
        .filter(
          (x) =>
            okPayload(x) && Number.isFinite(x.at) && x.at > Date.now() - HOUR && /^\d+-\d$/.test(x.k || '')
        )
        .slice(0, 400)
        .map(({ k, at, iv, c }) => ({ k, at, iv, c }));
      const o = req.headers.get('Origin') || '',
        ok = await box.save(
          b.id,
          { endpoint: s.endpoint, keys: { p256dh: s.keys.p256dh, auth: s.keys.auth } },
          /^https:\/\//.test(o) ? o : 'https://example.com',
          items
        );
      return ok ? json({ ok: true, v: 2, items: items.length }) : json({ error: 'full' }, 403);
    }
    if (path === '/test')
      return okPayload(b.p) ? json(await box.test(b.id, b.p)) : json({ error: 'bad' }, 400);
    if (path === '/off') {
      await box.remove(b.id);
      return json({ ok: true });
    }
    return json({ error: 'not found' }, 404);
  },
};
