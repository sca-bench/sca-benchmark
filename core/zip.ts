// 최소한의 zip 읽기와 쓰기. 취약점 DB 보관 묶음을 만들고 복원할 때 쓴다(외부 의존성 없음).
// 쓰기는 시각과 속성을 고정하고 항목의 압축 바이트를 그대로 옮기므로, 같은 입력이면 같은 바이트가 나온다.
// 항목 수는 zip64 로 65,535 를 넘을 수 있다. 4GiB 를 넘는 항목이나 오프셋은 다루지 않는다.
// 암호화, 분할, 로컬 헤더와 중앙 디렉터리가 어긋나는 파일은 거부한다.
import { crc32, inflateRawSync } from "node:zlib";

export interface ZipEntry {
  name: string;
  /** 0 저장, 8 deflate */
  method: number;
  crc: number;
  compressedSize: number;
  size: number;
  /** 압축된 상태의 내용 */
  raw: Buffer;
}

export function readZip(buf: Buffer): ZipEntry[] {
  let eocd = buf.length - 22;
  while (eocd >= 0 && buf.readUInt32LE(eocd) !== 0x06054b50) eocd--;
  if (eocd < 0) throw new Error("zip 이 아니다(끝 레코드가 없다)");
  const split = () => new Error("분할된 zip 은 다루지 않는다");
  if (buf.readUInt16LE(eocd + 4) !== 0 || buf.readUInt16LE(eocd + 6) !== 0 || buf.readUInt16LE(eocd + 8) !== buf.readUInt16LE(eocd + 10)) throw split();
  let count = buf.readUInt16LE(eocd + 10);
  let offset = buf.readUInt32LE(eocd + 16);
  if (eocd >= 20 && buf.readUInt32LE(eocd - 20) === 0x07064b50) {
    const z64 = Number(buf.readBigUInt64LE(eocd - 20 + 8));
    if (buf.readUInt32LE(eocd - 16) !== 0 || buf.readUInt32LE(eocd - 4) > 1 || buf.readUInt32LE(z64 + 16) !== 0 || buf.readUInt32LE(z64 + 20) !== 0) throw split();
    count = Number(buf.readBigUInt64LE(z64 + 32));
    offset = Number(buf.readBigUInt64LE(z64 + 48));
  }
  const entries: ZipEntry[] = [];
  for (let i = 0; i < count; i++) {
    if (buf.readUInt32LE(offset) !== 0x02014b50) throw new Error("zip 중앙 디렉터리가 손상됐다");
    const flags = buf.readUInt16LE(offset + 8);
    const method = buf.readUInt16LE(offset + 10);
    const crc = buf.readUInt32LE(offset + 16);
    const compressedSize = buf.readUInt32LE(offset + 20);
    const size = buf.readUInt32LE(offset + 24);
    const nameLength = buf.readUInt16LE(offset + 28);
    const extraLength = buf.readUInt16LE(offset + 30);
    const commentLength = buf.readUInt16LE(offset + 32);
    const local = buf.readUInt32LE(offset + 42);
    const name = buf.toString("utf8", offset + 46, offset + 46 + nameLength);
    if (compressedSize === 0xffffffff || size === 0xffffffff || local === 0xffffffff) throw new Error(`4GiB 를 넘는 zip 항목은 다루지 않는다: ${name}`);
    // 비트 0 은 암호화, 비트 6 은 강한 암호화다.
    if ((flags | buf.readUInt16LE(local + 6)) & 0x41) throw new Error(`암호화된 zip 항목은 다루지 않는다: ${name}`);
    if (buf.readUInt16LE(offset + 34) !== 0) throw split();
    const localNameLength = buf.readUInt16LE(local + 26);
    // 비트 3(data descriptor)이면 로컬 헤더의 crc 와 크기는 0 일 수 있다.
    const deferred = (buf.readUInt16LE(local + 6) & 0x8) !== 0;
    const same = (at: number, value: number) => buf.readUInt32LE(local + at) === value || (deferred && buf.readUInt32LE(local + at) === 0);
    if (buf.readUInt32LE(local) !== 0x04034b50 || buf.readUInt16LE(local + 8) !== method
      || buf.toString("utf8", local + 30, local + 30 + localNameLength) !== name
      || !same(14, crc) || !same(18, compressedSize) || !same(22, size)) {
      throw new Error(`zip 의 로컬 헤더와 중앙 디렉터리가 다르다: ${name}`);
    }
    const start = local + 30 + localNameLength + buf.readUInt16LE(local + 28);
    entries.push({ name, method, crc, compressedSize, size, raw: buf.subarray(start, start + compressedSize) });
    offset += 46 + nameLength + extraLength + commentLength;
  }
  return entries;
}

export function entryData(e: ZipEntry): Buffer {
  if (e.method !== 0 && e.method !== 8) throw new Error(`지원하지 않는 압축 방식 ${e.method}: ${e.name}`);
  const data = e.method === 0 ? e.raw : inflateRawSync(e.raw, { maxOutputLength: Math.max(e.size, 1) });
  if (data.length !== e.size || crc32(data) !== e.crc) throw new Error(`zip 항목이 손상됐다: ${e.name}`);
  return data;
}

/** 압축하지 않고 담는 항목 */
export function storedEntry(name: string, data: Buffer): ZipEntry {
  return { name, method: 0, crc: crc32(data), compressedSize: data.length, size: data.length, raw: data };
}

// 1980-01-01 00:00. 실행 시각이 결과에 들어가지 않게 고정한다.
const DOS_TIME = 0;
const DOS_DATE = 0x21;
const UTF8_FLAG = 0x800;

export function writeZip(entries: ZipEntry[]): Buffer {
  const parts: Buffer[] = [];
  const central: Buffer[] = [];
  let offset = 0;
  for (const e of entries) {
    const name = Buffer.from(e.name, "utf8");
    if (offset + e.compressedSize > 0xfffffffe) throw new Error("4GiB 를 넘는 zip 은 만들지 않는다");
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(UTF8_FLAG, 6);
    local.writeUInt16LE(e.method, 8);
    local.writeUInt16LE(DOS_TIME, 10);
    local.writeUInt16LE(DOS_DATE, 12);
    local.writeUInt32LE(e.crc, 14);
    local.writeUInt32LE(e.compressedSize, 18);
    local.writeUInt32LE(e.size, 22);
    local.writeUInt16LE(name.length, 26);
    const head = Buffer.alloc(46);
    head.writeUInt32LE(0x02014b50, 0);
    head.writeUInt16LE(20, 4);
    local.copy(head, 6, 4, 30);
    head.writeUInt32LE(offset, 42);
    parts.push(local, name, e.raw);
    central.push(head, name);
    offset += 30 + name.length + e.raw.length;
  }
  const directory = Buffer.concat(central);
  const zip64 = entries.length > 0xfffe;
  const tail: Buffer[] = [];
  if (zip64) {
    const record = Buffer.alloc(56);
    record.writeUInt32LE(0x06064b50, 0);
    record.writeBigUInt64LE(44n, 4);
    record.writeUInt16LE(45, 12);
    record.writeUInt16LE(45, 14);
    record.writeBigUInt64LE(BigInt(entries.length), 24);
    record.writeBigUInt64LE(BigInt(entries.length), 32);
    record.writeBigUInt64LE(BigInt(directory.length), 40);
    record.writeBigUInt64LE(BigInt(offset), 48);
    const locator = Buffer.alloc(20);
    locator.writeUInt32LE(0x07064b50, 0);
    locator.writeBigUInt64LE(BigInt(offset + directory.length), 8);
    locator.writeUInt32LE(1, 16);
    tail.push(record, locator);
  }
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(zip64 ? 0xffff : entries.length, 8);
  eocd.writeUInt16LE(zip64 ? 0xffff : entries.length, 10);
  eocd.writeUInt32LE(directory.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...parts, directory, ...tail, eocd]);
}
