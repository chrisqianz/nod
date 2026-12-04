import { createHash, createHmac, randomBytes } from 'node:crypto';
import { Buffer } from 'node:buffer';
import { md4 } from './md4.ts';

const signature = Buffer.from('NTLMSSP\0', 'ascii');

const negotiateUnicode = 0x00000001;
const negotiateOem = 0x00000002;
const negotiateRequestTarget = 0x00000004;
const negotiateSign = 0x00000010;
const negotiateSeal = 0x00000020;
const negotiateNtlm = 0x00000200;
const negotiateAlwaysSign = 0x00008000;
const negotiateExtendedSessionSecurity = 0x00080000;
const negotiateTargetInfo = 0x00800000;
const negotiateVersion = 0x02000000;
const negotiate128 = 0x20000000;
const negotiate56 = 0x80000000;

export const ntlmType1Flags =
  (negotiateUnicode |
    negotiateOem |
    negotiateRequestTarget |
    negotiateNtlm |
    negotiateAlwaysSign |
    negotiateExtendedSessionSecurity |
    negotiateTargetInfo |
    negotiate128 |
    negotiate56) >>>
  0;

export type NtlmType2 = {
  flags: number;
  challenge: Buffer;
  targetInfo: Buffer;
};

export type NtlmCredentials = {
  username: string;
  password: string;
  domain: string;
  basicUsername: string;
  workstation?: string;
};

function securityBuffer(length: number, offset: number) {
  const buffer = Buffer.alloc(8);
  buffer.writeUInt16LE(length, 0);
  buffer.writeUInt16LE(length, 2);
  buffer.writeUInt32LE(offset, 4);
  return buffer;
}

function readSecurityBuffer(message: Buffer, offset: number) {
  const length = message.readUInt16LE(offset);
  const start = message.readUInt32LE(offset + 4);
  return message.subarray(start, start + length);
}

function avPair(id: number, value: Buffer) {
  const header = Buffer.alloc(4);
  header.writeUInt16LE(id, 0);
  header.writeUInt16LE(value.length, 2);
  return Buffer.concat([header, value]);
}

function readAvPair(blob: Buffer, id: number) {
  for (let offset = 0; offset + 4 <= blob.length;) {
    const pairId = blob.readUInt16LE(offset);
    const length = blob.readUInt16LE(offset + 2);
    if (pairId === 0) return undefined;
    if (pairId === id) return blob.subarray(offset + 4, offset + 4 + length);
    offset += 4 + length;
  }
  return undefined;
}

function stripAvPairs(blob: Buffer, ids: number[]) {
  const parts: Buffer[] = [];
  for (let offset = 0; offset + 4 <= blob.length;) {
    const pairId = blob.readUInt16LE(offset);
    const length = blob.readUInt16LE(offset + 2);
    if (pairId === 0) break;
    if (!ids.includes(pairId)) parts.push(blob.subarray(offset, offset + 4 + length));
    offset += 4 + length;
  }
  return Buffer.concat(parts);
}

export function channelBindingsToken(certificateDer: Buffer) {
  const header = Buffer.alloc(16);
  header.writeUInt32LE(0, 0);
  header.writeUInt32LE(0, 4);
  header.writeUInt32LE(1, 8);
  header.writeUInt32LE(certificateDer.length, 12);
  return createHash('sha256')
    .update(Buffer.concat([header, certificateDer, Buffer.alloc(4)]))
    .digest();
}

export function createType1Message(domain = '', workstation = '') {
  const domainBytes = Buffer.from(domain, 'utf16le');
  const workstationBytes = Buffer.from(workstation, 'utf16le');
  const header = Buffer.alloc(32);
  signature.copy(header, 0);
  header.writeUInt32LE(1, 8);
  header.writeUInt32LE(ntlmType1Flags, 12);
  securityBuffer(domainBytes.length, 32).copy(header, 16);
  securityBuffer(workstationBytes.length, 32 + domainBytes.length).copy(header, 24);
  return Buffer.concat([header, domainBytes, workstationBytes]);
}

export function parseType2Message(message: Buffer): NtlmType2 {
  if (
    message.length < 40 ||
    !message.subarray(0, 8).equals(signature) ||
    message.readUInt32LE(8) !== 2
  )
    throw new Error('The server sent an invalid NTLM challenge.');
  const flags = message.readUInt32LE(20);
  const challenge = Buffer.from(message.subarray(24, 32));
  const targetInfo =
    flags & negotiateTargetInfo && message.length >= 48
      ? readSecurityBuffer(message, 40)
      : Buffer.alloc(0);
  return { flags, challenge, targetInfo };
}

function fileTime(value: number) {
  const stamp = BigInt(value) * 10_000n + 116_444_736_000_000_000n;
  const buffer = Buffer.alloc(8);
  buffer.writeBigUInt64LE(stamp);
  return buffer;
}

function ntowfV2(credentials: NtlmCredentials) {
  const domain = credentials.domain.toUpperCase();
  const key = md4(Buffer.from(credentials.password, 'utf16le'));
  return createHmac('md5', key)
    .update(Buffer.from(`${credentials.username.toUpperCase()}${domain}`, 'utf16le'))
    .digest();
}

export type NtlmType3Options = {
  type1?: Buffer;
  type2Raw?: Buffer;
  channelBindings?: Buffer;
  targetName?: string;
};

export function createType3Message(
  type2: NtlmType2,
  credentials: NtlmCredentials,
  options: NtlmType3Options = {},
) {
  const extendedProtection = Boolean(options.channelBindings && options.type1 && options.type2Raw);
  const domain = Buffer.from(credentials.domain.toUpperCase(), 'utf16le');
  const username = Buffer.from(credentials.username, 'utf16le');
  const workstation = Buffer.from((credentials.workstation ?? '').toUpperCase(), 'utf16le');
  const key = ntowfV2(credentials);
  const clientChallenge = randomBytes(8);
  let targetInfo = type2.targetInfo.length ? type2.targetInfo : Buffer.from([0, 0, 0, 0]);
  let timestamp = fileTime(Date.now());
  if (extendedProtection) {
    let supplied = type2.targetInfo;
    if (supplied.length >= 4 && supplied.readUInt32LE(supplied.length - 4) === 0)
      supplied = supplied.subarray(0, supplied.length - 4);
    const serverFlags = readAvPair(supplied, 6);
    const serverTimestamp = readAvPair(supplied, 7);
    if (serverTimestamp?.length === 8) timestamp = Buffer.from(serverTimestamp);
    const flags = Buffer.alloc(4);
    flags.writeUInt32LE(
      (serverFlags?.length === 4 ? serverFlags.readUInt32LE(0) : 0) | 0x00000002,
      0,
    );
    targetInfo = Buffer.concat([
      stripAvPairs(supplied, [6, 9, 10]),
      avPair(6, flags),
      avPair(10, options.channelBindings!),
      ...(options.targetName ? [avPair(9, Buffer.from(options.targetName, 'utf16le'))] : []),
      Buffer.alloc(4),
    ]);
  }
  const blob = Buffer.concat([
    Buffer.from([0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    timestamp,
    clientChallenge,
    Buffer.alloc(4),
    targetInfo,
    Buffer.alloc(4),
  ]);
  const ntProof = createHmac('md5', key)
    .update(Buffer.concat([type2.challenge, blob]))
    .digest();
  const ntResponse = Buffer.concat([ntProof, blob]);
  const lmResponse = Buffer.concat([
    createHmac('md5', key)
      .update(Buffer.concat([type2.challenge, clientChallenge]))
      .digest(),
    clientChallenge,
  ]);
  const flags =
    (type2.flags &
      (negotiateUnicode |
        negotiateOem |
        negotiateSign |
        negotiateSeal |
        negotiateExtendedSessionSecurity |
        negotiate128 |
        negotiate56)) |
    negotiateNtlm |
    negotiateAlwaysSign |
    (extendedProtection ? negotiateVersion : 0);
  const includeVersion = extendedProtection || Boolean(type2.flags & negotiateVersion);
  const headerLength = extendedProtection ? 88 : includeVersion ? 72 : 64;
  const domainOffset = headerLength;
  const usernameOffset = domainOffset + domain.length;
  const workstationOffset = usernameOffset + username.length;
  const lmOffset = workstationOffset + workstation.length;
  const ntOffset = lmOffset + lmResponse.length;
  const header = Buffer.alloc(headerLength);
  signature.copy(header, 0);
  header.writeUInt32LE(3, 8);
  securityBuffer(lmResponse.length, lmOffset).copy(header, 12);
  securityBuffer(ntResponse.length, ntOffset).copy(header, 20);
  securityBuffer(domain.length, domainOffset).copy(header, 28);
  securityBuffer(username.length, usernameOffset).copy(header, 36);
  securityBuffer(workstation.length, workstationOffset).copy(header, 44);
  securityBuffer(0, ntOffset + ntResponse.length).copy(header, 52);
  header.writeUInt32LE(flags >>> 0, 60);
  if (includeVersion) {
    header[64] = 10;
    header[65] = 0;
    header.writeUInt16LE(19045, 66);
    header.writeUIntLE(0, 68, 3);
    header[71] = 15;
  }
  const message = Buffer.concat([header, domain, username, workstation, lmResponse, ntResponse]);
  if (extendedProtection) {
    const exportedSessionKey = createHmac('md5', key).update(ntProof).digest();
    const mic = createHmac('md5', exportedSessionKey)
      .update(Buffer.concat([options.type1!, options.type2Raw!, message]))
      .digest();
    mic.copy(message, 72);
  }
  return message;
}

export function parseCredentials(value: string): NtlmCredentials {
  const parsed = JSON.parse(value) as {
    username?: unknown;
    password?: unknown;
    domain?: unknown;
    workstation?: unknown;
  };
  if (
    typeof parsed.username !== 'string' ||
    !parsed.username.trim() ||
    typeof parsed.password !== 'string' ||
    !parsed.password
  )
    throw new Error('The saved Exchange sign-in is incomplete. Connect the account again.');
  const username = parsed.username.trim();
  const explicitDomain = typeof parsed.domain === 'string' ? parsed.domain.trim() : undefined;
  const split = /^([^\\/]+)[\\/](.+)$/.exec(username);
  const email = /^([^@]+)@(.+)$/.exec(username);
  const domain = explicitDomain || (split ? split[1]! : email ? email[2]! : '');
  const account = split ? split[2]! : email ? email[1]! : username;
  const basicUsername = explicitDomain
    ? `${explicitDomain}\\${account}`
    : split
      ? `${split[1]}\\${split[2]}`
      : email
        ? `${email[1]}@${email[2]}`
        : username;
  return {
    username: account,
    password: parsed.password,
    domain,
    basicUsername,
    ...(typeof parsed.workstation === 'string' && parsed.workstation.trim()
      ? { workstation: parsed.workstation.trim() }
      : {}),
  };
}
