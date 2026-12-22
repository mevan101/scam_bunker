// Run your own Scam Bunker Telegram checker. Started by `npm start` when TELEGRAM_BOT_TOKEN is set, or on its own:
//   TELEGRAM_BOT_TOKEN=... node bots/telegram        (or: npm run telegram, which reads .env)
// Environment: TELEGRAM_BOT_TOKEN (required, from @BotFather), TELEGRAM_API_BASE (default https://api.telegram.org),
// SB_PUBLIC_URL (app link in replies, optional),
// TELEGRAM_DEFAULT_COUNTRY (reporting routes when a user's country is unknown: BD, IN, UK, US or EU; optional).
'use strict';
const { createBot } = require('./bot');

function start(opts = {}) {
  const bot = createBot({
    token: process.env.TELEGRAM_BOT_TOKEN,
    apiBase: (process.env.TELEGRAM_API_BASE || 'https://api.telegram.org').replace(/\/+$/, ''),
    appUrl: process.env.SB_PUBLIC_URL || undefined,
    defaultCountry: process.env.TELEGRAM_DEFAULT_COUNTRY || '',
    ...opts,
  });
  bot.start().catch(e => (opts.log || console).error(`Telegram checker stopped: ${e.message}`));
  return bot;
}

module.exports = { start };

if (require.main === module) {
  if (!process.env.TELEGRAM_BOT_TOKEN) {
    console.error('Set TELEGRAM_BOT_TOKEN (create a bot with @BotFather on Telegram), e.g. in .env, then run: npm run telegram');
    process.exit(1);
  }
  const bot = start();
  for (const s of ['SIGINT', 'SIGTERM']) process.on(s, () => { bot.stop(); process.exit(0); });
}
