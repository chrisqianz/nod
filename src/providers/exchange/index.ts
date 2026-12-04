import type { DiscoveredCatalog, DiscoveredTransport } from '../../ports/discovered.ts';
import {
  calendarBody,
  createEventBody,
  createExchangeClient,
  exchangeTools,
  parseCalendar,
  parseCreatedId,
  parseMail,
  parseMailList,
  readMailBody,
  searchMailBody,
  sendMailBody,
} from './client.ts';

function endpoint(value: string) {
  const url = URL.parse(value);
  if (
    !url ||
    !['http:', 'https:'].includes(url.protocol) ||
    url.username ||
    url.password ||
    url.search ||
    url.hash
  )
    throw new Error('Use an http or https Exchange address without a query or fragment.');
  return url.href;
}

export function createExchangeTransport(
  path: {
    endpoint: string;
    auth: 'ntlm' | 'basic';
    insecure?: boolean;
    extendedProtection?: boolean;
  },
  secret: string,
): DiscoveredTransport {
  const client = () => createExchangeClient(path, secret);
  const signalFor = (signal?: AbortSignal) => signal ?? AbortSignal.timeout(60_000);
  return {
    validateEndpoint: async (value) => endpoint(value),
    async http() {
      throw new Error('Use an Exchange tool for this connection.');
    },
    async listTools(_endpoint, _headers, signal): Promise<DiscoveredCatalog> {
      await client().call(searchMailBody({ limit: 1 }), signalFor(signal));
      return {
        tools: exchangeTools,
        instructions:
          'This is an on-premises Exchange mailbox and calendar. Use search_mail before read_mail, and send_mail or create_calendar_event only for work the owner asked for.',
      };
    },
    async callTool(_endpoint, _headers, name, input, signal) {
      const call = client();
      const active = signalFor(signal);
      if (name === 'search_mail') {
        const envelope = await call.call(searchMailBody(input), active);
        return { messages: parseMailList(envelope) };
      }
      if (name === 'read_mail') {
        if (typeof input.id !== 'string' || !input.id) throw new Error('Choose a message to read.');
        return parseMail(await call.call(readMailBody(input.id), active));
      }
      if (name === 'send_mail') {
        const envelope = await call.call(sendMailBody(input), active);
        return { sent: true, id: parseCreatedId(envelope) };
      }
      if (name === 'list_calendar') {
        const envelope = await call.call(calendarBody(input), active);
        return { events: parseCalendar(envelope) };
      }
      if (name === 'create_calendar_event') {
        const envelope = await call.call(createEventBody(input), active);
        return { created: true, id: parseCreatedId(envelope) };
      }
      throw new Error('This Exchange tool is unavailable.');
    },
  };
}
