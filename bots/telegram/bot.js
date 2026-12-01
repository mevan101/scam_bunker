// Scam Bunker Telegram checker: long polling (getUpdates) against the Bot API, so it needs only outbound HTTPS to
// api.telegram.org and no open port. Messages are checked in memory with the web app's own engine (engine.js) and
// forgotten. Nothing is written to disk; the only state is per-chat timestamps for rate limiting, held in memory.
// Logs never contain message text, names, usernames or chat ids.
'use strict';
const { createEngine } = require('./engine');

const MEDIA = ['photo', 'video', 'document', 'animation', 'voice', 'audio', 'video_note', 'sticker'];
const FORWARD = ['forward_origin', 'forward_from', 'forward_from_chat', 'forward_sender_name', 'forward_date'];

class TelegramError extends Error {
  constructor(method, body) {
    super(`Telegram ${method}: ${body.error_code || '?'} ${body.description || 'error'}`);
    this.code = body.error_code; this.retryAfter = body.parameters?.retry_after;
  }
}

// Sliding-window limiter: `allow(key)` → 'ok' | 'notify' (first refusal in the window) | 'drop'. Only timestamps kept.
function rateLimiter({ max = 20, windowMs = 60e3, now = Date.now } = {}) {
  const seen = new Map();
  let swept = now();
  function allow(key) {
    const t = now();
    if (t - swept > windowMs) { for (const [k, v] of seen) if (!v.times.some(x => t - x < windowMs)) seen.delete(k); swept = t; }
    const e = seen.get(key) || { times: [], told: 0 };
    e.times = e.times.filter(x => t - x < windowMs);
    seen.set(key, e);
    if (e.times.length < max) { e.times.push(t); return 'ok'; }
    if (t - e.told >= windowMs) { e.told = t; return 'notify'; }
    return 'drop';
  }
  return { allow, size: () => seen.size };
}

function createBot({
  token, fetch = globalThis.fetch, engine, appUrl, defaultCountry, log = console,
  apiBase = process.env.TELEGRAM_API_BASE || 'https://api.telegram.org', pollTimeout = 50, perChat = 20, perMinute = 600, now = Date.now,
  sleep = ms => new Promise(r => setTimeout(r, ms)), // keeps a stand-alone bot alive while it backs off
} = {}) {
  if (!token) throw new Error('TELEGRAM_BOT_TOKEN is not set');
  apiBase = String(apiBase || 'https://api.telegram.org').replace(/\/+$/, '');
  engine = engine || createEngine({ appUrl, defaultCountry });
  const chats = rateLimiter({ max: perChat, now }), all = rateLimiter({ max: perMinute, now });
  const stats = { checked: 0, limited: 0, media: 0, errors: 0 };
  let offset = 0, me = null, stopped = false, ctrl = null, backoff = 1000;

  async function call(method, body = {}, timeoutMs = 15e3) {
    ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs); timer.unref?.();
    try {
      const r = await fetch(`${apiBase}/bot${token}/${method}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body), signal: ctrl.signal, redirect: 'error' });
      const j = await r.json().catch(() => ({ ok: false, error_code: r.status, description: 'bad response' }));
      if (!j.ok) throw new TelegramError(method, j);
      return j.result;
    } finally { clearTimeout(timer); }
  }
  // Extract the underlying OS/socket error code (handles Node fetch's AggregateError on dual-stack refused connections).
  function errCode(e) {
    if (!e || typeof e !== 'object') return '';
    if (typeof e.code === 'string' && e.code) return e.code;
    if (e.cause) { const c = errCode(e.cause); if (c) return c; }
    if (Array.isArray(e.errors)) { for (const x of e.errors) { const c = errCode(x); if (c) return c; } }
    return '';
  }
  // A short, content-free reason for logs (the token is part of the URL, so never log the URL or a raw fetch error).
  const why = e => (e instanceof TelegramError ? e.message : `network error (${errCode(e) || (e?.name && e.name !== 'TypeError' ? e.name : 'connection failed')})`);

  async function send(chatId, text, replyTo) {
    if (all.allow('*') !== 'ok') return;
    const body = { chat_id: chatId, text, link_preview_options: { is_disabled: true }, ...(replyTo ? { reply_parameters: { message_id: replyTo, allow_sending_without_reply: true } } : {}) };
    try { await call('sendMessage', body); } catch (e) {
      if (!(e instanceof TelegramError && e.code === 429 && e.retryAfter)) throw e;
      await sleep(Math.min(e.retryAfter, 60) * 1000);
      await call('sendMessage', body);
    }
  }

  const textOf = m => (m ? String(m.text ?? m.caption ?? '') : '');
  const linksOf = m => (m ? [...(m.entities || []), ...(m.caption_entities || [])].filter(e => e.type === 'text_link' && e.url).map(e => e.url) : []);
  const isForwarded = m => FORWARD.some(k => m[k] != null);
  const hasMedia = m => MEDIA.some(k => m[k] != null);

  async function handleUpdate(u) {
    const m = u && u.message;
    if (!m || !m.chat || m.chat.type === 'channel' || m.from?.is_bot) return;
    const priv = m.chat.type === 'private', lc = m.from?.language_code || '';
    let text = textOf(m);
    const cmd = isForwarded(m) ? null : /^\/([A-Za-z_]+)(?:@(\w+))?(?:\s+([\s\S]*))?$/.exec(text.trim()); // a forwarded "/start …" is a message to check
    const name = me?.username ? `@${me.username}` : null;
    if (cmd && cmd[2] && me?.username && cmd[2].toLowerCase() !== me.username.toLowerCase()) return; // another bot's command
    // In groups, act only when asked: a command, a mention, or a reply to one of our messages.
    const mentioned = !!name && text.toLowerCase().includes(name.toLowerCase());
    const repliedToUs = !!me && m.reply_to_message?.from?.id === me.id;
    if (!priv && !cmd && !mentioned && !repliedToUs) return;

    const verdict = chats.allow(priv ? m.chat.id : `${m.chat.id}:${m.from?.id}`);
    if (verdict !== 'ok') {
      stats.limited++;
      if (verdict === 'notify') await send(m.chat.id, engine.text(engine.pickLang({ languageCode: lc, text }), 'slowDown'), m.message_id);
      return;
    }

    let target = m, forwarded = isForwarded(m);
    if (cmd) {
      const c = cmd[1].toLowerCase(), args = (cmd[3] || '').trim(), lang = engine.pickLang({ languageCode: lc, text: args });
      if (c === 'start' || c === 'privacy') return send(m.chat.id, engine.text(lang, 'privacy'), priv ? undefined : m.message_id);
      if (c === 'help') return send(m.chat.id, engine.text(lang, 'help'), priv ? undefined : m.message_id);
      if (c === 'report') {
        const code = args.toUpperCase().replace(/^GB$/, 'UK');
        return send(m.chat.id, engine.reportText(lang, engine.reporting[code] ? code : engine.countryFor(lc || (lang === 'bn' ? 'bn' : ''))), m.message_id);
      }
      if (c !== 'check') return send(m.chat.id, engine.text(lang, 'help'), m.message_id);
      text = args;
    } else if (name) text = text.replace(new RegExp(name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'ig'), '').trim();
    // "/check" or a bare mention in reply to a message checks that message.
    if (!text && m.reply_to_message && !(m.reply_to_message.from?.id === me?.id)) { target = m.reply_to_message; text = textOf(target); forwarded = true; }

    if (!text.trim()) {
      if (hasMedia(target)) stats.media++;
      return send(m.chat.id, engine.text(engine.pickLang({ languageCode: lc, text: '' }), hasMedia(target) ? 'media' : 'empty'), m.message_id);
    }
    const r = engine.check({ text, links: linksOf(target), languageCode: lc, forwarded });
    stats.checked++;
    await send(m.chat.id, r.reply, m.message_id);
  }

  async function pollOnce() {
    const updates = await call('getUpdates', { offset, timeout: pollTimeout, allowed_updates: ['message'] }, (pollTimeout + 15) * 1000);
    for (const u of updates || []) {
      offset = Math.max(offset, u.update_id + 1);
      try { await handleUpdate(u); } catch (e) { stats.errors++; log.error(`Telegram checker: could not answer a message: ${why(e)}`); }
    }
    return (updates || []).length;
  }

  async function wait(e) {
    const ms = e instanceof TelegramError && e.retryAfter ? e.retryAfter * 1000 : backoff;
    backoff = Math.min(backoff * 2, 60e3);
    await sleep(ms);
  }

  async function start() {
    while (!stopped && !me) {
      try { me = await call('getMe'); } catch (e) {
        if (e instanceof TelegramError && (e.code === 401 || e.code === 404)) { log.error('Telegram checker: TELEGRAM_BOT_TOKEN was rejected by Telegram. Check the token from @BotFather.'); stopped = true; return; }
        log.error(`Telegram checker: ${why(e)}; retrying`); await wait(e);
      }
    }
    if (stopped) return;
    backoff = 1000;
    log.log(`  Telegram checker: on as @${me.username} (long polling; messages are checked in memory and not saved)`);
    while (!stopped) {
      try { await pollOnce(); backoff = 1000; } catch (e) {
        if (stopped) break;
        if (e instanceof TelegramError && e.code === 401) { log.error('Telegram checker: TELEGRAM_BOT_TOKEN was rejected by Telegram. Stopping.'); stopped = true; break; }
        if (e instanceof TelegramError && e.code === 409) {
          log.error(`Telegram checker: ${why(e)}. Is another copy running, or a webhook set?`);
          if (/webhook/i.test(e.message)) await call('deleteWebhook', { drop_pending_updates: false }).catch(() => { });
        } else log.error(`Telegram checker: ${why(e)}; retrying`);
        await wait(e);
      }
    }
  }

  function stop() { stopped = true; try { ctrl?.abort(); } catch { } }

  return { start, stop, pollOnce, handleUpdate, call, stats, rateLimiter: chats, get offset() { return offset; }, set me(v) { me = v; }, get me() { return me; } };
}

module.exports = { createBot, rateLimiter, TelegramError };
