/**
 * Exfiltration endpoints (data, pure): chat bots, webhooks, hosted form back-ends and request-capture services that
 * phishing kits use to deliver what victims type to the operator. Updating the list is a normal commit.
 */
export type ExfilKind = 'telegram' | 'discord' | 'slack' | 'apps-script' | 'form-backend' | 'request-bin';

export interface ExfilEndpoint { kind: ExfilKind; host: string; path?: RegExp; label: string }

/** Matched on the parsed host (an entry matches itself and its subdomains), then on the path when given. */
export const EXFIL_ENDPOINTS: readonly ExfilEndpoint[] = [
  { kind: 'telegram', host: 'api.telegram.org', path: /^\/bot\d{5,12}:[\w-]{20,}\//, label: 'Telegram Bot API' },
  { kind: 'discord', host: 'discord.com', path: /^\/api\/(?:v\d+\/)?webhooks\//, label: 'Discord webhook' },
  { kind: 'discord', host: 'discordapp.com', path: /^\/api\/(?:v\d+\/)?webhooks\//, label: 'Discord webhook' },
  { kind: 'slack', host: 'hooks.slack.com', label: 'Slack incoming webhook' },
  { kind: 'apps-script', host: 'script.google.com', path: /^\/macros\/s\//, label: 'Google Apps Script web app' },
  { kind: 'form-backend', host: 'formspree.io', label: 'Formspree' },
  { kind: 'form-backend', host: 'formsubmit.co', label: 'FormSubmit' },
  { kind: 'form-backend', host: 'getform.io', label: 'Getform' },
  { kind: 'form-backend', host: 'submit-form.com', label: 'Formspark' },
  { kind: 'form-backend', host: 'api.web3forms.com', label: 'Web3Forms' },
  { kind: 'form-backend', host: 'formcarry.com', label: 'Formcarry' },
  { kind: 'form-backend', host: 'basin.usebasin.com', label: 'Basin' },
  { kind: 'request-bin', host: 'webhook.site', label: 'webhook.site' },
  { kind: 'request-bin', host: 'm.pipedream.net', label: 'Pipedream' },
  { kind: 'request-bin', host: 'ntfy.sh', label: 'ntfy' },
  { kind: 'request-bin', host: 'requestcatcher.com', label: 'Request Catcher' },
  { kind: 'request-bin', host: 'requestbin.net', label: 'RequestBin' },
];

/** Chat bots and request-capture services: no business receiving form data on a sign-in or payment page. */
export const CHAT_KINDS: readonly ExfilKind[] = ['telegram', 'discord', 'slack', 'request-bin'];

/** A Telegram bot token is the attacker's credential, not evidence the analyst needs: keep the bot id only. */
export const redactBotToken = (s: string): string =>
  s.replace(/(\/bot\d{5,12}):[\w-]+/gi, '$1:[token removed]').replace(/\b(\d{8,10}):[A-Za-z0-9_-]{35}\b/g, '$1:[token removed]');

/** Token-shaped string used when the script builds the URL by concatenation ('…/bot' + token). Group 1 is the bot id. */
export const TELEGRAM_TOKEN = /\b(\d{8,10}):[A-Za-z0-9_-]{35}\b/;

/** Discord webhook tokens and Slack webhook secrets are credentials too: keep the path up to the id. */
export const redactWebhook = (s: string): string =>
  s.replace(/(\/api\/(?:v\d+\/)?webhooks\/\d{5,25})\/[\w-]+/gi, '$1/[token removed]').replace(/(hooks\.slack\.com\/services\/[A-Z0-9]+\/[A-Z0-9]+)\/[\w-]+/gi, '$1/[secret removed]');

export const redactExfil = (s: string): string => redactWebhook(redactBotToken(s));
