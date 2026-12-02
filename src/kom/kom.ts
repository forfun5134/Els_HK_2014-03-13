/**
 * KOM (KOG GC TEAM MASSFILE V.0.3.) reader.
 *
 * Format reverse-engineered from KGCMassFileManager::CMassFile::LoadMassFile
 * (x2.exe.c:300715) and _GetMemberFile (x2.exe.c:302912):
 *
 *   offset 0   : MASSFILE_HEADER (60 bytes)
 *                char strVersionInfo[50]  ("KOG GC TEAM MASSFILE V.0.3.")
 *                u32  iTotalFileNo
 *                bool bCompressed (1 byte + padding)
 *   offset 60  : u32 filetime (unused by client)
 *   offset 64  : u32 adler32 (unused by client; binary-format data offset)
 *   offset 68  : u32 headersize (XML length)
 *   offset 72  : XML manifest: <Files><File Name Size CompressedSize
 *                Checksum FileTime Algorithm/>...</Files>
 *   offset 72+headersize : member data, contiguous in XML order.
 *                Each member occupies CompressedSize bytes.
 *                Algorithm 0: zlib stream.
 *                Algorithm 2: XORCRCDecrypt(zlib stream) — Lua bytecode.
 *
 * The client ignores Checksum/FileTime/Algorithm when parsing the XML
 * (only Name/Size/CompressedSize are read); offsets accumulate sequentially.
 * Checksum in the XML is Adler-32 of the *stored* (compressed) bytes.
 */

import { xorCrcDecrypt } from "./xor-crc.ts";

export interface KomMemberMeta {
  name: string;
  size: number;
  compressedSize: number;
  checksum: string;
  fileTime: string;
  algorithm: number;
  /** Absolute offset of stored bytes within the KOM file. */
  offset: number;
}

export interface KomArchive {
  path: string;
  totalFileNo: number;
  compressed: boolean;
  members: KomMemberMeta[];
  /** Raw file bytes (for lazy extraction). */
  data: Uint8Array;
}

const HEADER_SIZE = 60;
const XML_OFFSET = 72;

/** Parse the member XML manifest. Members are contiguous from `dataStart`. */
export function parseMemberXml(xml: string, dataStart: number): KomMemberMeta[] {
  const members: KomMemberMeta[] = [];
  const re =
    /<File Name="([^"]+)" Size="(\d+)" CompressedSize="(\d+)" Checksum="([0-9a-fA-F]+)" FileTime="([0-9a-fA-F]+)" Algorithm="(\d+)" \/>/g;
  let m: RegExpExecArray | null;
  let offset = dataStart;
  while ((m = re.exec(xml)) !== null) {
    const compressedSize = Number(m[3]);
    members.push({
      name: m[1],
      size: Number(m[2]),
      compressedSize,
      checksum: m[4],
      fileTime: m[5],
      algorithm: Number(m[6]),
      offset,
    });
    offset += compressedSize;
  }
  return members;
}

export function parseKomHeader(data: Uint8Array, path: string): KomArchive {
  if (data.length < XML_OFFSET) throw new Error(`${path}: too small`);
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const totalFileNo = view.getUint32(52, true);
  const compressed = view.getUint8(56) !== 0;
  const xmlLen = view.getUint32(68, true);
  const xml = new TextDecoder("utf-8").decode(data.subarray(XML_OFFSET, XML_OFFSET + xmlLen));
  const members = parseMemberXml(xml, XML_OFFSET + xmlLen);
  return { path, totalFileNo, compressed, members, data };
}

/**
 * Decode stored member bytes: XOR-CRC decrypt for Algorithm 2, then zlib inflate.
 * Returns the member's uncompressed content (Size bytes).
 */
export async function decodeStored(stored: Uint8Array, member: KomMemberMeta): Promise<Uint8Array> {
  let zlibBytes: Uint8Array = stored;
  if (member.algorithm === 2) {
    zlibBytes = xorCrcDecrypt(stored, member.name, member.compressedSize);
  }
  const stream = new Blob([zlibBytes as BlobPart])
    .stream()
    .pipeThrough(new DecompressionStream("deflate"));
  const result = new Uint8Array(await new Response(stream).arrayBuffer());
  if (result.length !== member.size) {
    throw new Error(
      `${member.name}: size mismatch (got ${result.length}, want ${member.size})`,
    );
  }
  return result;
}

/** Extract + decode one member from an archive already held in memory. */
export async function extractMember(
  archive: KomArchive,
  member: KomMemberMeta,
): Promise<Uint8Array> {
  const stored = archive.data.subarray(member.offset, member.offset + member.compressedSize);
  return decodeStored(stored, member);
}

/** Find a member by case-insensitive name (client uppercases names). */
export function findMember(
  archive: KomArchive,
  name: string,
): KomMemberMeta | undefined {
  const upper = name.toUpperCase();
  return archive.members.find((m) => m.name.toUpperCase() === upper);
}
