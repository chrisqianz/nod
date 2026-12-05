import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { spawnSync } from 'node:child_process';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { createServer as createHttpsServer } from 'node:https';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { once } from 'node:events';
import { DOMParser } from '@xmldom/xmldom';
import test from 'node:test';
import { createExchangeTransport } from '../src/providers/exchange/index.ts';
import {
  calendarBody,
  createEventBody,
  deleteEventBody,
  parseCalendar,
  parseCreatedId,
  parseMail,
  parseMailList,
  readMailBody,
  respondEventBody,
  searchMailBody,
  sendMailBody,
} from '../src/providers/exchange/client.ts';
import { md4 } from '../src/providers/exchange/md4.ts';
import {
  createType1Message,
  createType3Message,
  ntlmType1Flags,
  parseCredentials,
  parseType2Message,
} from '../src/providers/exchange/ntlm.ts';

type Element = NonNullable<ReturnType<DOMParser['parseFromString']>['documentElement']>;

const signature = Buffer.from('NTLMSSP\0', 'ascii');
const negotiateTargetInfo = 0x00800000;
const negotiateUnicode = 0x00000001;

function hex(value: Uint8Array) {
  return Buffer.from(value).toString('hex');
}

function envelope(xml: string): Element {
  const document = new DOMParser().parseFromString(xml, 'text/xml');
  const root = document.documentElement;
  assert.ok(root);
  return root;
}

function securityBuffer(message: Buffer, offset: number) {
  const length = message.readUInt16LE(offset);
  const start = message.readUInt32LE(offset + 4);
  return message.subarray(start, start + length);
}

function type2Message(flags: number, challenge: Buffer, targetInfo: Buffer) {
  const payloadOffset = 56;
  const header = Buffer.alloc(payloadOffset);
  signature.copy(header, 0);
  header.writeUInt32LE(2, 8);
  header.writeUInt32LE(flags, 20);
  challenge.copy(header, 24);
  header.writeUInt16LE(targetInfo.length, 40);
  header.writeUInt16LE(targetInfo.length, 42);
  header.writeUInt32LE(payloadOffset, 44);
  return Buffer.concat([header, targetInfo]);
}

test('md4 matches the published vectors', () => {
  assert.equal(hex(md4(Buffer.from(''))), '31d6cfe0d16ae931b73c59d7e0c089c0');
  assert.equal(hex(md4(Buffer.from('a'))), 'bde52cb31de33e46245e05fbdbd6fb24');
  assert.equal(hex(md4(Buffer.from('abc'))), 'a448017aaf21d8525fc10ae87aa6729d');
  assert.equal(hex(md4(Buffer.from('message digest'))), 'd9130a8164549fe818874806e1c7014b');
  assert.equal(
    hex(md4(Buffer.from('abcdefghijklmnopqrstuvwxyz'))),
    'd79e1c308aa5bbcdeea8ed63df412da9',
  );
  assert.equal(
    hex(
      md4(
        Buffer.from(
          '12345678901234567890123456789012345678901234567890123456789012345678901234567890',
        ),
      ),
    ),
    'e33b4ddc9c38f2199c3e7b164fcc0536',
  );
});

test('parseCredentials normalises domain, email and basic usernames', () => {
  const domainUser = parseCredentials(
    JSON.stringify({ username: 'CORP\\alice', password: 'secret' }),
  );
  assert.equal(domainUser.username, 'alice');
  assert.equal(domainUser.domain, 'CORP');
  assert.equal(domainUser.basicUsername, 'CORP\\alice');

  const emailUser = parseCredentials(
    JSON.stringify({ username: 'alice@corp.example', password: 'secret' }),
  );
  assert.equal(emailUser.username, 'alice');
  assert.equal(emailUser.domain, 'corp.example');
  assert.equal(emailUser.basicUsername, 'alice@corp.example');

  const explicitDomain = parseCredentials(
    JSON.stringify({ username: 'alice', password: 'secret', domain: 'CORP' }),
  );
  assert.equal(explicitDomain.domain, 'CORP');
  assert.equal(explicitDomain.basicUsername, 'CORP\\alice');

  assert.throws(() => parseCredentials(JSON.stringify({ username: 'alice' })), /incomplete/);
  assert.throws(() => parseCredentials('not json'), SyntaxError);
});

test('the Type 1 message carries the domain and workstation buffers', () => {
  const message = createType1Message('CORP', 'WS01');
  assert.equal(message.readUInt32LE(8), 1);
  assert.equal(message.readUInt32LE(12), ntlmType1Flags);
  assert.deepEqual(securityBuffer(message, 16), Buffer.from('CORP', 'utf16le'));
  assert.deepEqual(securityBuffer(message, 24), Buffer.from('WS01', 'utf16le'));
  assert.equal(message.readUInt32LE(20), 32);
  assert.equal(message.readUInt32LE(28), 32 + Buffer.from('CORP', 'utf16le').length);
});

test('the Type 2 challenge is read from the documented offsets', () => {
  const challenge = Buffer.from('0123456789abcdef', 'hex');
  const targetInfo = Buffer.concat([
    Buffer.from([2, 0, 12, 0]),
    Buffer.from('CORP', 'utf16le'),
    Buffer.from([0, 0, 0, 0]),
  ]);
  const parsed = parseType2Message(
    type2Message(negotiateTargetInfo | negotiateUnicode, challenge, targetInfo),
  );
  assert.equal(parsed.flags, negotiateTargetInfo | negotiateUnicode);
  assert.deepEqual(parsed.challenge, challenge);
  assert.deepEqual(parsed.targetInfo, targetInfo);

  const withoutTargetInfo = parseType2Message(
    type2Message(negotiateUnicode, challenge, Buffer.alloc(0)),
  );
  assert.equal(withoutTargetInfo.targetInfo.length, 0);

  assert.throws(
    () => parseType2Message(Buffer.concat([signature, Buffer.alloc(32)])),
    /invalid NTLM challenge/,
  );
});

test('the Type 3 response proves the challenge with the derived key', async () => {
  const { createHmac } = await import('node:crypto');
  const challenge = Buffer.from('fedcba9876543210', 'hex');
  const targetInfo = Buffer.concat([
    Buffer.from([2, 0, 8, 0]),
    Buffer.from('CORP', 'utf16le'),
    Buffer.from([0, 0, 0, 0]),
  ]);
  const credentials = parseCredentials(
    JSON.stringify({ username: 'alice', password: 'secret', domain: 'corp' }),
  );
  const message = createType3Message(
    parseType2Message(type2Message(negotiateTargetInfo | 0x40000000, challenge, targetInfo)),
    credentials,
  );

  assert.equal(message.readUInt32LE(8), 3);
  assert.deepEqual(securityBuffer(message, 28), Buffer.from('CORP', 'utf16le'));
  assert.deepEqual(securityBuffer(message, 36), Buffer.from('alice', 'utf16le'));
  assert.equal(ntlmType1Flags & 0x40000000, 0);
  assert.equal(message.readUInt32LE(60) & 0x40000000, 0);
  assert.equal(message.readUInt16LE(52), 0);

  const key = createHmac('md5', md4(Buffer.from('secret', 'utf16le')))
    .update(Buffer.from('ALICECORP', 'utf16le'))
    .digest();
  const ntResponse = securityBuffer(message, 20);
  const blob = ntResponse.subarray(16);
  assert.deepEqual(blob.subarray(0, 8), Buffer.from([1, 1, 0, 0, 0, 0, 0, 0]));
  assert.deepEqual(blob.subarray(24, 28), Buffer.alloc(4));
  assert.deepEqual(blob.subarray(28, 28 + targetInfo.length), targetInfo);

  const expectedProof = createHmac('md5', key)
    .update(Buffer.concat([challenge, blob]))
    .digest();
  assert.deepEqual(ntResponse.subarray(0, 16), expectedProof);

  const lmResponse = securityBuffer(message, 12);
  const clientChallenge = blob.subarray(16, 24);
  assert.deepEqual(
    lmResponse.subarray(0, 16),
    createHmac('md5', key)
      .update(Buffer.concat([challenge, clientChallenge]))
      .digest(),
  );
  assert.deepEqual(lmResponse.subarray(16), clientChallenge);
});

test('EWS request builders escape values and reject empty required fields', () => {
  const search = searchMailBody({ query: 'a & b <c>', limit: 5, unreadOnly: true });
  assert.match(search, /Substring="&amp;"/);
  assert.match(search, /Substring="&lt;c&gt;"/);
  assert.match(search, /MaxEntriesReturned="5"/);
  assert.match(search, /item:IsRead/);

  assert.match(readMailBody('AAMk"1'), /Id="AAMk&quot;1"/);

  assert.match(
    sendMailBody({ to: ['a@b.c'], subject: 'Hi & bye', body: '<p>x</p>' }),
    /Hi &amp; bye/,
  );
  assert.match(
    sendMailBody({ to: ['a@b.c'], subject: 's', body: 'b', html: true }),
    /BodyType="HTML"/,
  );
  assert.throws(() => sendMailBody({ subject: 's', body: 'b' }), /at least one recipient/);

  assert.match(calendarBody({ limit: 10 }), /MaxEntriesReturned="10"/);
  assert.throws(() => createEventBody({ start: '2026-01-01' }), /event title/);
  assert.match(
    createEventBody({
      subject: 'Standup',
      start: '2026-01-01T09:00:00Z',
      end: '2026-01-01T09:30:00Z',
    }),
    /2026-01-01T09:00:00.000Z/,
  );
});

test('EWS responses are parsed into message and calendar records', () => {
  const list =
    envelope(`<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:t="types" xmlns:m="messages"><soap:Body><m:FindItemResponse><m:ResponseMessages><m:FindItemResponseMessage ResponseClass="Success"><m:RootFolder><t:Items><t:Message><t:ItemId Id="AAMk="/><t:Subject>Quarterly plan</t:Subject><t:From><t:Mailbox><t:EmailAddress>alice@corp.example</t:EmailAddress><t:Name>Alice</t:Name></t:Mailbox></t:From><t:DateTimeReceived>2026-01-02T03:04:05Z</t:DateTimeReceived><t:IsRead>false</t:IsRead><t:HasAttachments>true</t:HasAttachments><t:Body BodyType="Text">Line one
Line two</t:Body></t:Message></t:Items></m:RootFolder></m:FindItemResponseMessage></m:ResponseMessages></m:FindItemResponse></soap:Body></soap:Envelope>`);
  const messages = parseMailList(list);
  assert.equal(messages.length, 1);
  assert.deepEqual(messages[0], {
    id: 'AAMk=',
    subject: 'Quarterly plan',
    from: 'alice@corp.example',
    fromName: 'Alice',
    receivedAt: '2026-01-02T03:04:05.000Z',
    unread: true,
    hasAttachments: true,
    preview: 'Line one Line two',
  });

  const mail = envelope(
    `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:t="types" xmlns:m="messages"><soap:Body><m:GetItemResponse><m:ResponseMessages><m:GetItemResponseMessage ResponseClass="Success"><m:Items><t:Message><t:ItemId Id="AAMk="/><t:Subject>Report</t:Subject><t:From><t:Mailbox><t:EmailAddress>alice@corp.example</t:EmailAddress></t:Mailbox></t:From><t:ToRecipients><t:Mailbox><t:EmailAddress>bob@corp.example</t:EmailAddress><t:Name>Bob</t:Name></t:Mailbox></t:ToRecipients><t:DateTimeReceived>2026-01-02T03:04:05Z</t:DateTimeReceived><t:IsRead>true</t:IsRead><t:Body BodyType="Text">Hello Bob</t:Body><t:Attachments><t:FileAttachment><t:Name>report.pdf</t:Name><t:ContentType>application/pdf</t:ContentType><t:Size>1234</t:Size></t:FileAttachment></t:Attachments></t:Message></m:Items></m:GetItemResponseMessage></m:ResponseMessages></m:GetItemResponse></soap:Body></soap:Envelope>`,
  );
  const detail = parseMail(mail);
  assert.equal(detail.subject, 'Report');
  assert.deepEqual(detail.to, [{ address: 'bob@corp.example', name: 'Bob' }]);
  assert.deepEqual(detail.attachments, [
    { name: 'report.pdf', contentType: 'application/pdf', size: 1234 },
  ]);
  assert.equal(detail.unread, false);

  const calendar = envelope(
    `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:t="types" xmlns:m="messages"><soap:Body><m:FindItemResponse><m:ResponseMessages><m:FindItemResponseMessage ResponseClass="Success"><m:RootFolder><t:Items><t:CalendarItem><t:ItemId Id="CAL1"/><t:Subject>Standup</t:Subject><t:Start>2026-01-05T09:00:00Z</t:Start><t:End>2026-01-05T09:30:00Z</t:End><t:Location>Room 4</t:Location><t:IsAllDayEvent>false</t:IsAllDayEvent><t:Organizer><t:Mailbox><t:EmailAddress>alice@corp.example</t:EmailAddress></t:Mailbox></t:Organizer><t:RequiredAttendees><t:Mailbox><t:EmailAddress>bob@corp.example</t:EmailAddress></t:Mailbox></t:RequiredAttendees></t:CalendarItem></t:Items></m:RootFolder></m:FindItemResponseMessage></m:ResponseMessages></m:FindItemResponse></soap:Body></soap:Envelope>`,
  );
  const events = parseCalendar(calendar);
  assert.equal(events.length, 1);
  assert.equal(events[0]!.subject, 'Standup');
  assert.equal(events[0]!.start, '2026-01-05T09:00:00.000Z');
  assert.equal(events[0]!.location, 'Room 4');
  assert.equal(events[0]!.organizer, 'alice@corp.example');
  assert.deepEqual(events[0]!.attendees, [{ address: 'bob@corp.example', name: undefined }]);

  assert.equal(
    parseCreatedId(
      envelope(
        `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:t="types" xmlns:m="messages"><soap:Body><m:CreateItemResponse><m:ResponseMessages><m:CreateItemResponseMessage ResponseClass="Success"><m:Items><t:Message><t:ItemId Id="NEW1"/></t:Message></m:Items></m:CreateItemResponseMessage></m:ResponseMessages></m:CreateItemResponse></soap:Body></soap:Envelope>`,
      ),
    ),
    'NEW1',
  );
});

test('meeting responses, cancellations, and invitations build valid EWS requests', () => {
  assert.match(
    respondEventBody({ id: 'CAL<1>', response: 'accept' }),
    /<m:CreateItem MessageDisposition="SendOnlyToAll"><m:Items><t:AcceptItem><t:ReferenceItemId Id="CAL&lt;1&gt;"\/><\/t:AcceptItem>/,
  );
  assert.match(
    respondEventBody({ id: 'CAL1', response: 'tentative', comment: 'Might make it & later' }),
    /<t:TentativelyAcceptItem><t:ReferenceItemId Id="CAL1"\/><t:Body BodyType="Text">Might make it &amp; later<\/t:Body>/,
  );
  const proposed = respondEventBody({
    id: 'CAL1',
    response: 'decline',
    proposedStart: '2026-01-06T09:00:00Z',
  });
  assert.match(proposed, /<t:DeclineItem>/);
  assert.match(proposed, /<t:ProposedStart>2026-01-06T09:00:00.000Z<\/t:ProposedStart>/);
  assert.match(proposed, /<t:ProposedEnd>2026-01-06T10:00:00.000Z<\/t:ProposedEnd>/);
  assert.throws(
    () => respondEventBody({ id: 'CAL1', response: 'maybe' }),
    /accept, tentative, or decline/,
  );
  assert.throws(() => respondEventBody({ response: 'accept' }), /meeting invitation/);

  assert.match(
    deleteEventBody({ id: 'CAL1' }),
    /DeleteType="MoveToDeletedItems" SendMeetingCancellations="SendToNone"/,
  );
  assert.match(
    deleteEventBody({ id: 'CAL1', cancel: true }),
    /SendMeetingCancellations="SendToAllAndSaveCopy"/,
  );
  assert.throws(() => deleteEventBody({}), /calendar event/);

  assert.match(calendarBody({}), /FieldURI="item:ItemClass"/);
  assert.match(calendarBody({}), /FieldURI="calendar:IsMeeting"/);
  assert.doesNotMatch(
    calendarBody({}),
    /MeetingResponseType|ResponseState/,
    'this Exchange build refuses these FieldURIs in ItemShape',
  );

  const invited = createEventBody({
    subject: 'Kickoff',
    start: '2026-01-06T09:00:00Z',
    end: '2026-01-06T10:00:00Z',
    attendees: ['a@corp.example'],
    optionalAttendees: ['b@corp.example'],
  });
  assert.match(invited, /SendMeetingInvitations="SendToAllAndSaveCopy"/);
  assert.match(invited, /<t:RequiredAttendees><t:Mailbox>/);
  assert.match(invited, /<t:OptionalAttendees><t:Mailbox>/);
  assert.match(
    createEventBody({
      subject: 'Solo',
      start: '2026-01-06T09:00:00Z',
      end: '2026-01-06T10:00:00Z',
    }),
    /SendMeetingInvitations="SendToNone"/,
  );
});

test('calendar events expose meeting kind and answer state', () => {
  const calendar = envelope(
    `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:t="types" xmlns:m="messages"><soap:Body><m:FindItemResponse><m:ResponseMessages><m:FindItemResponseMessage ResponseClass="Success"><m:RootFolder><t:Items><t:CalendarItem><t:ItemId Id="CAL1"/><t:Subject>Design review</t:Subject><t:Start>2026-01-06T09:00:00Z</t:Start><t:End>2026-01-06T10:00:00Z</t:End><t:IsAllDayEvent>false</t:IsAllDayEvent><t:ItemClass>IPM.Schedule.Meeting.Request</t:ItemClass><t:IsMeeting>true</t:IsMeeting><t:MeetingResponseType>Accept</t:MeetingResponseType><t:ResponseState>Accepted</t:ResponseState></t:CalendarItem><t:CalendarItem><t:ItemId Id="CAL2"/><t:Subject>Focus block</t:Subject><t:Start>2026-01-06T14:00:00Z</t:Start><t:End>2026-01-06T15:00:00Z</t:End><t:IsAllDayEvent>false</t:IsAllDayEvent><t:ItemClass>IPM.Appointment</t:ItemClass><t:MeetingResponseType>None</t:MeetingResponseType></t:CalendarItem></t:Items></m:RootFolder></m:FindItemResponseMessage></m:ResponseMessages></m:FindItemResponse></soap:Body></soap:Envelope>`,
  );
  const events = parseCalendar(calendar);
  assert.equal(events.length, 2);
  assert.equal(events[0]!.kind, 'request');
  assert.equal(events[0]!.isMeeting, true);
  assert.equal(events[0]!.answered, 'accept');
  assert.equal(events[0]!.responseState, 'accepted');
  assert.equal(events[1]!.kind, 'appointment');
  assert.equal(events[1]!.isMeeting, false);
  assert.equal(events[1]!.answered, undefined);
});

function findItemResponse() {
  return `<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:t="types" xmlns:m="messages"><soap:Body><m:FindItemResponse><m:ResponseMessages><m:FindItemResponseMessage ResponseClass="Success"><m:RootFolder><t:Items><t:Message><t:ItemId Id="AAMk="/><t:Subject>Hello</t:Subject><t:IsRead>true</t:IsRead></t:Message></t:Items></m:RootFolder></m:FindItemResponseMessage></m:ResponseMessages></m:FindItemResponse></soap:Body></soap:Envelope>`;
}

async function body(request: IncomingMessage) {
  const chunks: Buffer[] = [];
  for await (const chunk of request) chunks.push(Buffer.from(chunk));
  return Buffer.concat(chunks).toString('utf8');
}

async function listen(handler: (request: IncomingMessage, response: ServerResponse) => void) {
  const server = createServer(handler);
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const address = server.address();
  assert.ok(address && typeof address === 'object');
  return { server, endpoint: `http://127.0.0.1:${address.port}/EWS/Exchange.asmx` };
}

test('the Basic transport verifies the mailbox and runs tools over HTTP', async () => {
  const token = Buffer.from('CORP\\alice:secret').toString('base64');
  const seen: string[] = [];
  const { server, endpoint } = await listen(async (request, response) => {
    const xml = await body(request);
    seen.push(request.headers.authorization ?? '');
    if (request.headers.authorization !== `Basic ${token}`) {
      response.writeHead(401, { 'www-authenticate': 'Basic realm="Exchange"' });
      response.end();
      return;
    }
    response.writeHead(200, { 'content-type': 'text/xml' });
    response.end(findItemResponse());
  });
  try {
    const transport = createExchangeTransport(
      { endpoint, auth: 'basic' },
      JSON.stringify({ username: 'alice', password: 'secret', domain: 'CORP' }),
    );
    const catalog = await transport.listTools(endpoint, {});
    assert.ok(catalog.tools.some((tool) => tool.name === 'search_mail'));
    const result = (await transport.callTool(endpoint, {}, 'search_mail', { limit: 1 })) as {
      messages: { subject: string }[];
    };
    assert.equal(result.messages[0]!.subject, 'Hello');
    assert.equal(seen.length, 2);
    assert.ok(seen.every((header) => header === `Basic ${token}`));
  } finally {
    server.close();
    await once(server, 'close');
  }
});

test('the Basic transport reports refused credentials', async () => {
  const { server, endpoint } = await listen((_request, response) => {
    response.writeHead(401, { 'www-authenticate': 'Basic realm="Exchange"' });
    response.end();
  });
  try {
    const transport = createExchangeTransport(
      { endpoint, auth: 'basic' },
      JSON.stringify({ username: 'alice', password: 'wrong', domain: 'CORP' }),
    );
    await assert.rejects(transport.listTools(endpoint, {}), /refused the saved sign-in/);
  } finally {
    server.close();
    await once(server, 'close');
  }
});

test('an Error response class is reported with its response code', async () => {
  const token = Buffer.from('CORP\\alice:secret').toString('base64');
  const { server, endpoint } = await listen(async (request, response) => {
    await body(request);
    if (request.headers.authorization !== `Basic ${token}`) {
      response.writeHead(401, { 'www-authenticate': 'Basic realm="Exchange"' });
      response.end();
      return;
    }
    response.writeHead(200, { 'content-type': 'text/xml' });
    response.end(
      `<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:t="types" xmlns:m="messages"><soap:Body><m:FindItemResponse><m:ResponseMessages><m:FindItemResponseMessage ResponseClass="Error"><m:MessageText>The folder cannot be found.</m:MessageText><m:ResponseCode>ErrorFolderNotFound</m:ResponseCode></m:FindItemResponseMessage></m:ResponseMessages></m:FindItemResponse></soap:Body></soap:Envelope>`,
    );
  });
  try {
    const transport = createExchangeTransport(
      { endpoint, auth: 'basic' },
      JSON.stringify({ username: 'alice', password: 'secret', domain: 'CORP' }),
    );
    await assert.rejects(
      transport.listTools(endpoint, {}),
      /Exchange refused the request \(ErrorFolderNotFound\): The folder cannot be found\./,
    );
  } finally {
    server.close();
    await once(server, 'close');
  }
});

test('a SOAP fault delivered over HTTP 500 reports its reason', async () => {
  const token = Buffer.from('CORP\\alice:secret').toString('base64');
  const { server, endpoint } = await listen(async (request, response) => {
    await body(request);
    if (request.headers.authorization !== `Basic ${token}`) {
      response.writeHead(401, { 'www-authenticate': 'Basic realm="Exchange"' });
      response.end();
      return;
    }
    response.writeHead(500, { 'content-type': 'text/xml' });
    response.end(
      `<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" xmlns:e="errors"><s:Body><s:Fault><faultcode>a:ErrorInternalServerError</faultcode><faultstring xml:lang="en">The search index is unavailable.</faultstring><detail><e:ResponseCode>ErrorInternalServerError</e:ResponseCode></detail></s:Fault></s:Body></s:Envelope>`,
    );
  });
  try {
    const transport = createExchangeTransport(
      { endpoint, auth: 'basic' },
      JSON.stringify({ username: 'alice', password: 'secret', domain: 'CORP' }),
    );
    await assert.rejects(
      transport.listTools(endpoint, {}),
      /Exchange refused the request: The search index is unavailable\./,
    );
  } finally {
    server.close();
    await once(server, 'close');
  }
});

let selfSigned: Promise<{ key: Buffer; cert: Buffer } | null> | undefined;

function makeSelfSigned() {
  const dir = mkdtempSync(join(tmpdir(), 'nod-exchange-tls-'));
  const result = spawnSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:prime256v1',
      '-nodes',
      '-days',
      '1',
      '-keyout',
      join(dir, 'key.pem'),
      '-out',
      join(dir, 'cert.pem'),
      '-subj',
      '/CN=127.0.0.1',
      '-addext',
      'subjectAltName=IP:127.0.0.1',
    ],
    { stdio: 'ignore' },
  );
  if (result.status !== 0) return null;
  return {
    key: readFileSync(join(dir, 'key.pem')),
    cert: readFileSync(join(dir, 'cert.pem')),
  };
}

function tlsCertificates() {
  selfSigned ??= Promise.resolve(makeSelfSigned());
  return selfSigned;
}

async function listenTls(handler: (request: IncomingMessage, response: ServerResponse) => void) {
  const fixtures = await tlsCertificates();
  if (!fixtures) throw new Error('openssl is required for the HTTPS transport tests');
  const server = createHttpsServer({ key: fixtures.key, cert: fixtures.cert }, handler);
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const address = server.address();
  assert.ok(address && typeof address === 'object');
  return { server, endpoint: `https://127.0.0.1:${address.port}/EWS/Exchange.asmx` };
}

test('the transport reaches an HTTPS endpoint when the self-signed certificate is allowed', async () => {
  if (!(await tlsCertificates())) {
    console.warn('openssl is unavailable; skipping the HTTPS transport test');
    return;
  }
  const token = Buffer.from('alice:secret').toString('base64');
  const { server, endpoint } = await listenTls(async (request, response) => {
    await body(request);
    if (request.headers.authorization !== `Basic ${token}`) {
      response.writeHead(401, { 'www-authenticate': 'Basic realm="Exchange"' });
      response.end();
      return;
    }
    response.writeHead(200, { 'content-type': 'text/xml' });
    response.end(findItemResponse());
  });
  try {
    const transport = createExchangeTransport(
      { endpoint, auth: 'basic', insecure: true },
      JSON.stringify({ username: 'alice', password: 'secret' }),
    );
    const catalog = await transport.listTools(endpoint, {});
    assert.ok(catalog.tools.some((tool) => tool.name === 'search_mail'));
  } finally {
    server.close();
    await once(server, 'close');
  }
});

test('HTTPS refuses an untrusted certificate unless it is allowed', async () => {
  if (!(await tlsCertificates())) {
    console.warn('openssl is unavailable; skipping the HTTPS transport test');
    return;
  }
  const { server, endpoint } = await listenTls((_request, response) => {
    response.writeHead(200, { 'content-type': 'text/xml' });
    response.end(findItemResponse());
  });
  try {
    const transport = createExchangeTransport(
      { endpoint, auth: 'basic' },
      JSON.stringify({ username: 'alice', password: 'secret' }),
    );
    await assert.rejects(transport.listTools(endpoint, {}), /certificate/i);
  } finally {
    server.close();
    await once(server, 'close');
  }
});

test('the NTLM transport passes extended protection over HTTPS', async () => {
  const { createHash, createHmac, randomBytes, X509Certificate } = await import('node:crypto');
  const fixtures = await tlsCertificates();
  if (!fixtures) {
    console.warn('openssl is unavailable; skipping the extended protection test');
    return;
  }
  const certificateDer = new X509Certificate(fixtures.cert).raw;
  const bindingsHeader = Buffer.alloc(16);
  bindingsHeader.writeUInt32LE(0, 0);
  bindingsHeader.writeUInt32LE(0, 4);
  bindingsHeader.writeUInt32LE(1, 8);
  bindingsHeader.writeUInt32LE(certificateDer.length, 12);
  const bindingsHash = createHash('sha256')
    .update(Buffer.concat([bindingsHeader, certificateDer, Buffer.alloc(4)]))
    .digest();
  const challenge = randomBytes(8);
  const serverTimestamp = Buffer.from('00124deeae00d401', 'hex');
  const serverTargetInfo = Buffer.concat([
    Buffer.from([2, 0, 8, 0]),
    Buffer.from('CORP', 'utf16le'),
    Buffer.from([1, 0, 8, 0]),
    Buffer.from('EX01', 'utf16le'),
    Buffer.from([6, 0, 4, 0, 1, 0, 0, 0]),
    Buffer.from([7, 0, 8, 0]),
    serverTimestamp,
    Buffer.alloc(4),
  ]);
  const type2Flags = negotiateTargetInfo | negotiateUnicode | 0x00008000 | 0x00080000 | 0x02000000;
  let type1Sent: Buffer | undefined;
  let type2Sent: Buffer | undefined;
  const rejections: string[] = [];
  const { server, endpoint } = await listenTls(async (request, response) => {
    await body(request);
    const header = request.headers.authorization ?? '';
    if (!header.startsWith('NTLM ')) {
      response.writeHead(401, { 'www-authenticate': 'NTLM' });
      response.end();
      return;
    }
    const message = Buffer.from(header.slice(5), 'base64');
    if (message.readUInt32LE(8) === 1) {
      type1Sent = message;
      type2Sent = type2Message(type2Flags, challenge, serverTargetInfo);
      response.writeHead(401, { 'www-authenticate': `NTLM ${type2Sent.toString('base64')}` });
      response.end();
      return;
    }
    const refuse = (reason: string) => {
      rejections.push(reason);
      response.writeHead(401, { 'www-authenticate': 'NTLM' });
      response.end();
    };
    if (!type1Sent || !type2Sent) return refuse('missing handshake');
    if (message.length < 88) return refuse('header without the MIC');
    if (securityBuffer(message, 36).toString('utf16le') !== 'alice') return refuse('username');
    if (securityBuffer(message, 28).toString('utf16le') !== 'CORP') return refuse('domain');
    const ntResponse = securityBuffer(message, 20);
    const proof = ntResponse.subarray(0, 16);
    const blob = ntResponse.subarray(16);
    const derived = createHmac('md5', md4(Buffer.from('secret', 'utf16le')))
      .update(Buffer.from('ALICECORP', 'utf16le'))
      .digest();
    if (
      !createHmac('md5', derived)
        .update(Buffer.concat([challenge, blob]))
        .digest()
        .equals(proof)
    )
      return refuse('proof');
    const pairs = new Map<number, Buffer>();
    for (let offset = 28; offset + 4 <= blob.length;) {
      const id = blob.readUInt16LE(offset);
      const length = blob.readUInt16LE(offset + 2);
      if (id === 0) break;
      pairs.set(id, blob.subarray(offset + 4, offset + 4 + length));
      offset += 4 + length;
    }
    if (!pairs.get(10)?.equals(bindingsHash)) return refuse('channel bindings');
    if (pairs.get(9)?.toString('utf16le') !== 'HTTP/127.0.0.1') return refuse('target name');
    if (pairs.get(6)?.readUInt32LE(0) !== 3) return refuse('mic flag');
    if (!blob.subarray(8, 16).equals(serverTimestamp)) return refuse('timestamp');
    const exported = createHmac('md5', derived).update(proof).digest();
    const zeroed = Buffer.from(message);
    zeroed.fill(0, 72, 88);
    const mic = createHmac('md5', exported)
      .update(Buffer.concat([type1Sent, type2Sent, zeroed]))
      .digest();
    if (!mic.equals(message.subarray(72, 88))) return refuse('mic');
    response.writeHead(200, { 'content-type': 'text/xml' });
    response.end(findItemResponse());
  });
  try {
    const transport = createExchangeTransport(
      { endpoint, auth: 'ntlm', insecure: true, extendedProtection: true },
      JSON.stringify({ username: 'alice', password: 'secret', domain: 'CORP' }),
    );
    const catalog = await transport.listTools(endpoint, {});
    assert.ok(catalog.tools.some((tool) => tool.name === 'search_mail'));
    assert.deepEqual(rejections, []);
    assert.ok(type1Sent && type2Sent);
  } finally {
    server.close();
    await once(server, 'close');
  }
});
