import { Buffer } from 'node:buffer';
import { Agent, request as httpRequest } from 'node:http';
import { Agent as HttpsAgent, request as httpsRequest } from 'node:https';
import type { TLSSocket } from 'node:tls';
import { DOMParser, type Element, type Node } from '@xmldom/xmldom';
import type { DiscoveredTool } from '../../ports/discovered.ts';
import {
  channelBindingsToken,
  createType1Message,
  createType3Message,
  parseCredentials,
  parseType2Message,
} from './ntlm.ts';

const typesNamespace = 'http://schemas.microsoft.com/exchange/services/2006/types';
const messagesNamespace = 'http://schemas.microsoft.com/exchange/services/2006/messages';
const maxResponseBytes = 8 * 1024 * 1024;
const requestTimeoutMs = 60_000;
const exchangeDebug = process.env.NOD_EXCHANGE_DEBUG === '1';
const nonAscii = (value: string) =>
  [...value]
    .flatMap((ch) => {
      const code = ch.codePointAt(0) ?? 0;
      return code > 127 ? [`U+${code.toString(16).toUpperCase().padStart(4, '0')}`] : [];
    })
    .join(' ') || 'none';
const challengeSummary = (header: string | string[] | undefined) =>
  (Array.isArray(header) ? header.join(' | ') : (header ?? '')).replace(
    /[A-Za-z0-9+/=]{24,}/g,
    '<token>',
  ) || '(none)';

function escapeXml(value: string) {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&apos;');
}

function envelope(body: string) {
  return `<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:t="${typesNamespace}" xmlns:m="${messagesNamespace}"><soap:Header><t:RequestServerVersion Version="Exchange2010_SP2"/></soap:Header><soap:Body>${body}</soap:Body></soap:Envelope>`;
}

function soapEnvelope(text: string) {
  return /<(?:\w+:)?Envelope[\s>]/i.test(text);
}

function isElement(node: Node): node is Element {
  return node.nodeType === 1;
}

function localName(element: Element) {
  return (element.localName ?? element.tagName).toLowerCase();
}

function attribute(element: Element, name: string) {
  const value = element.getAttribute(name);
  return value === null ? undefined : value;
}

function children(element: Element) {
  return [...element.childNodes].filter(isElement);
}

function descendants(element: Element, name: string, found: Element[] = []) {
  const target = name.toLowerCase();
  for (const child of children(element)) {
    if (localName(child) === target) found.push(child);
    descendants(child, name, found);
  }
  return found;
}

function first(element: Element, name: string) {
  return descendants(element, name)[0];
}

function text(element: Element | undefined) {
  return element?.textContent?.trim() ?? '';
}

function childText(element: Element, name: string) {
  const target = name.toLowerCase();
  return text(children(element).find((child) => localName(child) === target));
}

function responseMessage(root: Element) {
  const messages: Element[] = [];
  const walk = (element: Element) => {
    for (const child of children(element)) {
      if (localName(child).endsWith('responsemessage')) messages.push(child);
      walk(child);
    }
  };
  walk(root);
  for (const message of messages) {
    const klass = attribute(message, 'ResponseClass');
    if (klass === 'Error') {
      const code = childText(message, 'ResponseCode');
      const detail = childText(message, 'MessageText');
      throw Object.assign(
        new Error(
          `Exchange refused the request${code ? ` (${code})` : ''}${detail ? `: ${detail}` : ''}`,
        ),
        { code },
      );
    }
  }
  return messages[0];
}

function mailbox(element: Element | undefined) {
  const box = element && (localName(element) === 'mailbox' ? element : first(element, 'Mailbox'));
  if (!box) return undefined;
  const address = childText(box, 'EmailAddress');
  const name = childText(box, 'Name');
  return { address: address || undefined, name: name || undefined };
}

function mailboxList(element: Element | undefined, container: string) {
  const parent = element && first(element, container);
  if (!parent) return [];
  return children(parent)
    .filter((child) => localName(child) === 'mailbox')
    .map((box) => mailbox(box))
    .filter((entry): entry is { address: string | undefined; name: string | undefined } =>
      Boolean(entry),
    );
}

type RequestResult = {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  text: string;
  certificate?: Buffer;
};

export type ExchangeCredentials = ReturnType<typeof parseCredentials>;

function authentication(header: string | string[] | undefined, scheme: string) {
  const values = Array.isArray(header) ? header : header ? [header] : [];
  for (const value of values) {
    const match = new RegExp(`(?:^|,\\s*)${scheme}(?:\\s+([A-Za-z0-9+/=]+))?(?:\\s*$|,)`, 'i').exec(
      value,
    );
    if (match) return match[1] ?? '';
  }
  return undefined;
}

async function send(
  endpoint: string,
  body: Buffer,
  agent: Agent,
  insecure: boolean,
  signal: AbortSignal,
  authorization?: string,
): Promise<RequestResult> {
  const url = new URL(endpoint);
  const sendRequest = url.protocol === 'https:' ? httpsRequest : httpRequest;
  return new Promise<RequestResult>((resolve, reject) => {
    const request = sendRequest(
      url,
      {
        method: 'POST',
        agent,
        signal,
        ...(url.protocol === 'https:' ? { rejectUnauthorized: !insecure } : {}),
        headers: {
          'content-type': 'text/xml; charset=utf-8',
          'content-length': String(body.byteLength),
          connection: 'keep-alive',
          accept: 'text/xml, application/xml',
          ...(authorization ? { authorization } : {}),
        },
      },
      (response) => {
        const socket = response.socket as unknown as TLSSocket | null;
        const raw =
          socket && typeof socket.getPeerCertificate === 'function'
            ? socket.getPeerCertificate(true).raw
            : undefined;
        const certificate = raw && raw.length > 0 ? Buffer.from(raw) : undefined;
        const chunks: Buffer[] = [];
        let bytes = 0;
        response.on('data', (chunk: Buffer) => {
          bytes += chunk.byteLength;
          if (bytes <= maxResponseBytes) chunks.push(chunk);
        });
        response.on('end', () =>
          resolve({
            status: response.statusCode ?? 0,
            headers: response.headers,
            text: Buffer.concat(chunks).toString('utf8'),
            ...(certificate ? { certificate } : {}),
          }),
        );
        response.on('error', reject);
      },
    );
    request.on('error', reject);
    request.end(body);
  });
}

export class ExchangeClient {
  constructor(
    private readonly endpoint: string,
    private readonly credentials: ExchangeCredentials,
    private readonly options: {
      auth: 'ntlm' | 'basic';
      insecure?: boolean;
      extendedProtection?: boolean;
    },
  ) {}

  private debug(step: string, fields: Record<string, unknown> = {}) {
    if (!exchangeDebug) return;
    console.log(
      `[ews-debug] ${step} ${JSON.stringify({ host: new URL(this.endpoint).host, auth: this.options.auth, ...fields })}`,
    );
  }

  private identity() {
    return {
      username: this.credentials.username,
      domain: this.credentials.domain,
      basicId: this.credentials.basicUsername,
      passwordChars: this.credentials.password.length,
      passwordNonAscii: nonAscii(this.credentials.password),
    };
  }

  private async request(soap: string, signal: AbortSignal) {
    this.debug('soap', { body: soap });
    const body = Buffer.from(soap, 'utf8');
    const socketOptions = { keepAlive: true, maxSockets: 1, maxFreeSockets: 1 };
    const makeAgent = () =>
      new URL(this.endpoint).protocol === 'https:'
        ? new HttpsAgent({ ...socketOptions, rejectUnauthorized: !this.options.insecure })
        : new Agent(socketOptions);
    const agent = makeAgent();
    this.debug('start', this.identity());
    try {
      const timed = AbortSignal.any([signal, AbortSignal.timeout(requestTimeoutMs)]);
      if (this.options.auth === 'basic') {
        const token = Buffer.from(
          `${this.credentials.basicUsername}:${this.credentials.password}`,
        ).toString('base64');
        const response = await send(
          this.endpoint,
          body,
          agent,
          Boolean(this.options.insecure),
          timed,
          `Basic ${token}`,
        );
        if (response.status === 401) {
          this.debug('basic rejected', {
            status: 401,
            wwwAuthenticate: challengeSummary(response.headers['www-authenticate']),
          });
          throw new Error(
            'Exchange refused the saved sign-in. Check the username, password and domain, then connect the account again.',
          );
        }
        if ((response.status < 200 || response.status >= 300) && !soapEnvelope(response.text))
          throw new Error(`Exchange answered HTTP ${response.status}.`);
        return response.text;
      }
      const type1 = createType1Message(this.credentials.domain);
      const type1Header = `NTLM ${type1.toString('base64')}`;
      let response = await send(
        this.endpoint,
        body,
        agent,
        Boolean(this.options.insecure),
        timed,
        type1Header,
      );
      let challenge =
        response.status === 401
          ? authentication(response.headers['www-authenticate'], 'NTLM')
          : undefined;
      for (let attempt = 2; response.status === 401 && !challenge && attempt <= 3; attempt++) {
        this.debug('ntlm retry', {
          attempt,
          wwwAuthenticate: challengeSummary(response.headers['www-authenticate']),
        });
        await new Promise((resolve) => setTimeout(resolve, 250 * attempt));
        response = await send(
          this.endpoint,
          body,
          makeAgent(),
          Boolean(this.options.insecure),
          timed,
          type1Header,
        );
        challenge =
          response.status === 401
            ? authentication(response.headers['www-authenticate'], 'NTLM')
            : undefined;
      }
      if (response.status !== 401) {
        if ((response.status < 200 || response.status >= 300) && !soapEnvelope(response.text)) {
          this.debug('http rejected', {
            status: response.status,
            body: response.text.slice(0, 500),
          });
          throw new Error(`Exchange answered HTTP ${response.status}.`);
        }
        return response.text;
      }
      if (!challenge) {
        this.debug('ntlm not offered', {
          status: 401,
          wwwAuthenticate: challengeSummary(response.headers['www-authenticate']),
        });
        throw new Error(
          'Exchange did not offer NTLM sign-in. Check the server address, or use Basic sign-in if the server allows it.',
        );
      }
      const type2Raw = Buffer.from(challenge, 'base64');
      const type2 = parseType2Message(type2Raw);
      const url = new URL(this.endpoint);
      const bindings =
        this.options.extendedProtection && url.protocol === 'https:' && response.certificate
          ? {
              type1,
              type2Raw,
              channelBindings: channelBindingsToken(response.certificate),
              targetName: `HTTP/${url.hostname}`,
            }
          : undefined;
      this.debug('ntlm challenge', {
        type2: challenge,
        extendedProtection: Boolean(bindings),
      });
      const type3 = createType3Message(type2, this.credentials, bindings ?? {});
      response = await send(
        this.endpoint,
        body,
        agent,
        Boolean(this.options.insecure),
        timed,
        `NTLM ${type3.toString('base64')}`,
      );
      if (response.status === 401) {
        this.debug('ntlm rejected after type 3', {
          status: 401,
          extendedProtection: Boolean(bindings),
          wwwAuthenticate: challengeSummary(response.headers['www-authenticate']),
        });
        throw new Error(
          'Exchange refused the saved sign-in. Check the username, password and domain, then connect the account again.',
        );
      }
      if ((response.status < 200 || response.status >= 300) && !soapEnvelope(response.text)) {
        this.debug('http rejected', {
          status: response.status,
          body: response.text.slice(0, 500),
        });
        throw new Error(`Exchange answered HTTP ${response.status}.`);
      }
      return response.text;
    } finally {
      agent.destroy();
    }
  }

  async call(body: string, signal: AbortSignal) {
    const xml = await this.request(envelope(body), signal);
    const document = new DOMParser().parseFromString(xml, 'text/xml');
    const envelopeNode = document.documentElement;
    if (!envelopeNode || localName(envelopeNode) !== 'envelope')
      throw new Error('Exchange returned an unreadable response.');
    const fault = first(envelopeNode, 'Fault');
    if (fault) {
      const reason =
        childText(first(fault, 'Reason') ?? fault, 'Text') || childText(fault, 'faultstring');
      throw new Error(`Exchange refused the request${reason ? `: ${reason}` : ''}`);
    }
    responseMessage(envelopeNode);
    return envelopeNode;
  }
}

function iso(value: string | undefined) {
  if (!value) return undefined;
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toISOString();
}

function messageFrom(element: Element) {
  const sender = mailbox(first(element, 'From'));
  const received = iso(childText(element, 'DateTimeReceived'));
  const body = childText(element, 'Body');
  return {
    id: attribute(first(element, 'ItemId') ?? element, 'Id'),
    subject: childText(element, 'Subject'),
    from: sender?.address,
    fromName: sender?.name,
    receivedAt: received,
    unread: childText(element, 'IsRead') === 'false',
    hasAttachments: childText(element, 'HasAttachments') === 'true',
    preview: body ? body.replace(/\s+/g, ' ').slice(0, 300) : undefined,
  };
}

function folderId(folder: string | undefined) {
  if (folder === 'all' || folder === 'archive') return 'msgfolderroot';
  return 'inbox';
}

export function searchMailBody(input: Record<string, unknown>) {
  const limit = Math.min(Math.max(Number(input.limit) || 20, 1), 50);
  const offset = Math.max(Number(input.offset) || 0, 0);
  const unread = input.unreadOnly === true;
  const query = typeof input.query === 'string' ? input.query.trim() : '';
  const folder = typeof input.folder === 'string' ? input.folder : undefined;
  const restrictions = [
    ...query
      .split(/\s+/)
      .filter(Boolean)
      .slice(0, 6)
      .map(
        (word) =>
          `<t:Or><t:Contains><t:FieldURI FieldURI="item:Subject"/><t:Substring Substring="${escapeXml(word)}"/></t:Contains><t:Contains><t:FieldURI FieldURI="item:Body"/><t:Substring Substring="${escapeXml(word)}"/></t:Contains></t:Or>`,
      ),
    ...(unread
      ? [
          `<t:IsEqualTo><t:FieldURI FieldURI="item:IsRead"/><t:FieldURIOrConstant><t:Constant Value="false"/></t:FieldURIOrConstant></t:IsEqualTo>`,
        ]
      : []),
  ];
  const restriction = restrictions.length
    ? restrictions.length === 1
      ? restrictions[0]!
      : `<t:And>${restrictions.join('')}</t:And>`
    : '';
  return `<m:FindItem Traversal="Shallow"><m:ItemShape><t:BaseShape>Default</t:BaseShape><t:BodyType>Text</t:BodyType><t:AdditionalProperties><t:FieldURI FieldURI="item:Body"/><t:FieldURI FieldURI="item:HasAttachments"/></t:AdditionalProperties></m:ItemShape><m:IndexedPageItemView MaxEntriesReturned="${limit}" Offset="${offset}" BasePoint="Beginning"/><m:SortOrder><t:FieldOrder Order="Descending"><t:FieldURI FieldURI="item:DateTimeReceived"/></t:FieldOrder></m:SortOrder>${restriction ? `<t:Restriction>${restriction}</t:Restriction>` : ''}<m:ParentFolderIds><t:DistinguishedFolderId Id="${folderId(folder)}"/></m:ParentFolderIds></m:FindItem>`;
}

export function readMailBody(id: string) {
  return `<m:GetItem><m:ItemShape><t:BaseShape>AllProperties</t:BaseShape><t:IncludeMimeContent>false</t:IncludeMimeContent><t:BodyType>Text</t:BodyType></m:ItemShape><m:ItemIds><t:ItemId Id="${escapeXml(id)}"/></m:ItemIds></m:GetItem>`;
}

function recipients(list: unknown) {
  if (!Array.isArray(list)) return '';
  return list
    .filter((value): value is string => typeof value === 'string' && Boolean(value.trim()))
    .map(
      (value) =>
        `<t:Mailbox><t:EmailAddress>${escapeXml(value.trim())}</t:EmailAddress></t:Mailbox>`,
    )
    .join('');
}

export function sendMailBody(input: Record<string, unknown>) {
  const to = recipients(input.to);
  if (!to) throw new Error('Add at least one recipient.');
  const cc = recipients(input.cc);
  const bcc = recipients(input.bcc);
  const subject = typeof input.subject === 'string' ? input.subject : '';
  const body = typeof input.body === 'string' ? input.body : '';
  const type = input.html === true ? 'HTML' : 'Text';
  return `<m:CreateItem MessageDisposition="SendAndSaveCopy"><m:SavedItemFolderId><t:DistinguishedFolderId Id="sentitems"/></m:SavedItemFolderId><m:Items><t:Message><t:Subject>${escapeXml(subject)}</t:Subject><t:Body BodyType="${type}">${escapeXml(body)}</t:Body><t:ToRecipients>${to}</t:ToRecipients>${cc ? `<t:CcRecipients>${cc}</t:CcRecipients>` : ''}${bcc ? `<t:BccRecipients>${bcc}</t:BccRecipients>` : ''}</t:Message></m:Items></m:CreateItem>`;
}

function date(value: unknown, fallback: Date) {
  if (typeof value === 'string') {
    const parsed = new Date(value);
    if (!Number.isNaN(parsed.getTime())) return parsed;
  }
  return fallback;
}

export function calendarBody(input: Record<string, unknown>) {
  const start = date(input.start, new Date());
  const end = date(input.end, new Date(start.getTime() + 7 * 24 * 60 * 60 * 1000));
  const limit = Math.min(Math.max(Number(input.limit) || 50, 1), 100);
  const additional =
    '<t:AdditionalProperties><t:FieldURI FieldURI="item:ItemClass"/><t:FieldURI FieldURI="calendar:IsMeeting"/></t:AdditionalProperties>';
  return `<m:FindItem Traversal="Shallow"><m:ItemShape><t:BaseShape>Default</t:BaseShape><t:BodyType>Text</t:BodyType>${additional}</m:ItemShape><t:CalendarView MaxEntriesReturned="${limit}" StartDate="${start.toISOString()}" EndDate="${end.toISOString()}"/><m:ParentFolderIds><t:DistinguishedFolderId Id="calendar"/></m:ParentFolderIds></m:FindItem>`;
}

export function createEventBody(input: Record<string, unknown>) {
  const subject = typeof input.subject === 'string' ? input.subject.trim() : '';
  if (!subject) throw new Error('Add an event title.');
  const start = date(input.start, new Date());
  const end = date(input.end, new Date(start.getTime() + 60 * 60 * 1000));
  const location = typeof input.location === 'string' ? input.location : '';
  const body = typeof input.body === 'string' ? input.body : '';
  const attendees = recipients(input.attendees);
  const optional = recipients(input.optionalAttendees);
  const meeting = Boolean(attendees || optional);
  const invitations = meeting ? 'SendToAllAndSaveCopy' : 'SendToNone';
  return `<m:CreateItem SendMeetingInvitations="${invitations}"><m:Items><t:CalendarItem><t:Subject>${escapeXml(subject)}</t:Subject><t:Body BodyType="Text">${escapeXml(body)}</t:Body><t:Start>${start.toISOString()}</t:Start><t:End>${end.toISOString()}</t:End>${location ? `<t:Location>${escapeXml(location)}</t:Location>` : ''}${attendees ? `<t:RequiredAttendees>${attendees}</t:RequiredAttendees>` : ''}${optional ? `<t:OptionalAttendees>${optional}</t:OptionalAttendees>` : ''}</t:CalendarItem></m:Items></m:CreateItem>`;
}

const responseObjects: Record<string, string> = {
  accept: 'AcceptItem',
  tentative: 'TentativelyAcceptItem',
  decline: 'DeclineItem',
};

export function respondEventBody(input: Record<string, unknown>) {
  const id = typeof input.id === 'string' ? input.id.trim() : '';
  if (!id) throw new Error('Choose the meeting invitation to answer.');
  const object = responseObjects[typeof input.response === 'string' ? input.response : ''];
  if (!object) throw new Error('Choose accept, tentative, or decline.');
  const comment = typeof input.comment === 'string' ? input.comment : '';
  const start = typeof input.proposedStart === 'string' ? new Date(input.proposedStart) : undefined;
  const proposedStart = start && !Number.isNaN(start.getTime()) ? start : undefined;
  const end = typeof input.proposedEnd === 'string' ? new Date(input.proposedEnd) : undefined;
  const proposedEnd =
    end && !Number.isNaN(end.getTime())
      ? end
      : proposedStart
        ? new Date(proposedStart.getTime() + 60 * 60 * 1000)
        : undefined;
  return `<m:CreateItem MessageDisposition="SendOnlyToAll"><m:Items><t:${object}><t:ReferenceItemId Id="${escapeXml(id)}"/>${comment ? `<t:Body BodyType="Text">${escapeXml(comment)}</t:Body>` : ''}${proposedStart ? `<t:ProposedStart>${proposedStart.toISOString()}</t:ProposedStart>` : ''}${proposedEnd ? `<t:ProposedEnd>${proposedEnd.toISOString()}</t:ProposedEnd>` : ''}</t:${object}></m:Items></m:CreateItem>`;
}

export function deleteEventBody(input: Record<string, unknown>) {
  const id = typeof input.id === 'string' ? input.id.trim() : '';
  if (!id) throw new Error('Choose the calendar event to remove.');
  const cancellations = input.cancel === true ? 'SendToAllAndSaveCopy' : 'SendToNone';
  return `<m:DeleteItem DeleteType="MoveToDeletedItems" SendMeetingCancellations="${cancellations}"><m:ItemIds><t:ItemId Id="${escapeXml(id)}"/></m:ItemIds></m:DeleteItem>`;
}

export function parseMailList(envelopeNode: Element) {
  const messages = descendants(envelopeNode, 'Message').filter(
    (element) => attribute(element, 'ResponseClass') === undefined,
  );
  return messages.map(messageFrom);
}

export function parseMail(envelopeNode: Element) {
  const message = descendants(envelopeNode, 'Message').find(
    (element) => attribute(element, 'ResponseClass') === undefined,
  );
  if (!message) throw new Error('Exchange did not return that message.');
  const sender = mailbox(first(message, 'From'));
  const attachments = children(first(message, 'Attachments') ?? message)
    .filter((child) => localName(child) === 'fileattachment')
    .map((attachment) => ({
      name: childText(attachment, 'Name'),
      contentType: childText(attachment, 'ContentType') || undefined,
      size: Number(childText(attachment, 'Size')) || undefined,
    }));
  return {
    id: attribute(first(message, 'ItemId') ?? message, 'Id'),
    subject: childText(message, 'Subject'),
    from: sender?.address,
    fromName: sender?.name,
    to: mailboxList(message, 'ToRecipients'),
    cc: mailboxList(message, 'CcRecipients'),
    receivedAt: iso(childText(message, 'DateTimeReceived')),
    unread: childText(message, 'IsRead') === 'false',
    body: childText(message, 'Body'),
    attachments,
  };
}

export function parseCalendar(envelopeNode: Element) {
  return descendants(envelopeNode, 'CalendarItem')
    .filter((element) => attribute(element, 'ResponseClass') === undefined)
    .map((item) => {
      const organizer = mailbox(first(item, 'Organizer'));
      const itemClass = childText(item, 'ItemClass');
      const meetingType = itemClass.startsWith('IPM.Schedule.Meeting.')
        ? itemClass.slice('IPM.Schedule.Meeting.'.length).toLowerCase()
        : itemClass === 'IPM.Appointment'
          ? 'appointment'
          : itemClass.toLowerCase() || undefined;
      const answered = childText(item, 'MeetingResponseType').toLowerCase();
      const isAnswered = answered && !['null', 'unknown', 'none'].includes(answered);
      return {
        id: attribute(first(item, 'ItemId') ?? item, 'Id'),
        subject: childText(item, 'Subject'),
        start: iso(childText(item, 'Start')),
        end: iso(childText(item, 'End')),
        location: childText(item, 'Location') || undefined,
        allDay: childText(item, 'IsAllDayEvent') === 'true',
        organizer: organizer?.address,
        attendees: mailboxList(item, 'RequiredAttendees'),
        kind: meetingType,
        isMeeting: childText(item, 'IsMeeting') === 'true',
        answered: isAnswered ? answered : undefined,
        responseState: childText(item, 'ResponseState').toLowerCase() || undefined,
      };
    });
}

export function parseCreatedId(envelopeNode: Element) {
  const item = descendants(envelopeNode, 'ItemId')[0];
  return item ? attribute(item, 'Id') : undefined;
}

export const exchangeTools: DiscoveredTool[] = [
  {
    name: 'search_mail',
    description:
      'Search the signed-in Exchange mailbox. Use folder "inbox" (default) or "all" for every folder. Returns the newest matching messages with a short preview.',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Words to match in the subject or message body.' },
        folder: { type: 'string', enum: ['inbox', 'all'] },
        unreadOnly: { type: 'boolean' },
        limit: { type: 'integer', minimum: 1, maximum: 50 },
        offset: { type: 'integer', minimum: 0 },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'read_mail',
    description:
      'Read one Exchange message by its item id, including recipients, body text and attachment names.',
    inputSchema: {
      type: 'object',
      properties: { id: { type: 'string', minLength: 1 } },
      required: ['id'],
      additionalProperties: false,
    },
  },
  {
    name: 'send_mail',
    description:
      'Send an email from the signed-in Exchange mailbox and save a copy in Sent Items. Confirm the recipients and text with the owner before sending.',
    inputSchema: {
      type: 'object',
      properties: {
        to: { type: 'array', items: { type: 'string' }, minItems: 1 },
        cc: { type: 'array', items: { type: 'string' } },
        bcc: { type: 'array', items: { type: 'string' } },
        subject: { type: 'string' },
        body: { type: 'string' },
        html: { type: 'boolean' },
      },
      required: ['to', 'subject', 'body'],
      additionalProperties: false,
    },
  },
  {
    name: 'list_calendar',
    description:
      'List Exchange calendar events between two times. Times are ISO 8601 strings; the default range is the next seven days.',
    inputSchema: {
      type: 'object',
      properties: {
        start: { type: 'string' },
        end: { type: 'string' },
        limit: { type: 'integer', minimum: 1, maximum: 100 },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'create_calendar_event',
    description:
      'Create an Exchange calendar event. Times are ISO 8601 strings. When attendees are listed the event is created as a meeting and invitations are sent; confirm the guest list with the owner first.',
    inputSchema: {
      type: 'object',
      properties: {
        subject: { type: 'string', minLength: 1 },
        start: { type: 'string' },
        end: { type: 'string' },
        location: { type: 'string' },
        body: { type: 'string' },
        attendees: { type: 'array', items: { type: 'string' } },
        optionalAttendees: { type: 'array', items: { type: 'string' } },
      },
      required: ['subject', 'start', 'end'],
      additionalProperties: false,
    },
  },
  {
    name: 'respond_calendar_event',
    description:
      'Answer a meeting invitation received in the Exchange calendar: accept, tentative, or decline. The response is sent to the organizer. Use list_calendar first and pass the event id of an invitation (kind "request"). Decline with proposedStart and proposedEnd to propose a new time. Confirm with the owner before responding.',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string', minLength: 1 },
        response: { type: 'string', enum: ['accept', 'tentative', 'decline'] },
        comment: { type: 'string', description: 'Optional note sent to the organizer.' },
        proposedStart: { type: 'string', description: 'Proposed new start (ISO 8601).' },
        proposedEnd: { type: 'string', description: 'Proposed new end (ISO 8601).' },
      },
      required: ['id', 'response'],
      additionalProperties: false,
    },
  },
  {
    name: 'delete_calendar_event',
    description:
      'Move an Exchange calendar event you created to Deleted Items. Pass cancel to send a meeting cancellation to attendees. Confirm with the owner before deleting.',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string', minLength: 1 },
        cancel: { type: 'boolean', description: 'Send cancellations to attendees.' },
      },
      required: ['id'],
      additionalProperties: false,
    },
  },
];

export function createExchangeClient(
  path: {
    endpoint: string;
    auth: 'ntlm' | 'basic';
    insecure?: boolean;
    extendedProtection?: boolean;
  },
  secret: string,
) {
  return new ExchangeClient(path.endpoint, parseCredentials(secret), {
    auth: path.auth,
    insecure: path.insecure,
    extendedProtection: path.extendedProtection,
  });
}
