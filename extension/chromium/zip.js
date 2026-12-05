// zip.js - minimal ZIP reader, enough to walk OSV's all.zip in the browser.
//
// OSV publishes its data as one archive of tens of thousands of single-advisory
// JSON files. Asking someone to unzip that and then hand-pick the files in a
// file dialog is not a workable flow, so the extension reads the archive itself.
//
// No library is bundled: Chromium's DecompressionStream("deflate-raw") does the
// inflating, which also keeps the extension free of remote script (MV3 forbids
// loading code from a CDN anyway).
//
// Supports stored (method 0) and deflate (method 8) entries, and ZIP64 archives,
// which matters because these archives routinely exceed the 65,535-entry field.

const EOCD_SIG = 0x06054b50;
const EOCD64_LOC_SIG = 0x07064b50;
const EOCD64_SIG = 0x06064b50;
const CEN_SIG = 0x02014b50;

/** Find the End Of Central Directory record, which may sit behind a comment. */
async function findEocd(file) {
  const tailLen = Math.min(file.size, 66_000); // max comment 65535 + record
  const tail = new DataView(await file.slice(file.size - tailLen).arrayBuffer());
  for (let i = tail.byteLength - 22; i >= 0; i--) {
    if (tail.getUint32(i, true) === EOCD_SIG) {
      return { view: tail, offset: i, base: file.size - tailLen };
    }
  }
  throw new Error("not a ZIP archive (no end-of-central-directory record found)");
}

/** Central directory location, following the ZIP64 locator when present. */
async function centralDirectory(file) {
  const { view, offset, base } = await findEocd(file);
  let entries = view.getUint16(offset + 10, true);
  let cdSize = view.getUint32(offset + 12, true);
  let cdOffset = view.getUint32(offset + 16, true);

  // ZIP64: the 32-bit fields are saturated and the real values live elsewhere.
  const needs64 = entries === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff;
  if (needs64 && offset >= 20 && view.getUint32(offset - 20, true) === EOCD64_LOC_SIG) {
    const eocd64Offset = Number(view.getBigUint64(offset - 20 + 8, true));
    const buf = new DataView(await file.slice(eocd64Offset, eocd64Offset + 56).arrayBuffer());
    if (buf.getUint32(0, true) === EOCD64_SIG) {
      entries = Number(buf.getBigUint64(32, true));
      cdSize = Number(buf.getBigUint64(40, true));
      cdOffset = Number(buf.getBigUint64(48, true));
    }
  }
  void base;
  return { entries, cdSize, cdOffset };
}

async function inflateRaw(bytes) {
  const stream = new Blob([bytes]).stream()
    .pipeThrough(new DecompressionStream("deflate-raw"));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

/**
 * Iterate the archive's files.
 * @param {File|Blob} file
 * @param {(name:string)=>boolean} [accept] - skip entries cheaply by name
 * @yields {{name:string, bytes:Uint8Array}}
 */
export async function* readZip(file, accept) {
  const { entries, cdSize, cdOffset } = await centralDirectory(file);
  const cd = new DataView(await file.slice(cdOffset, cdOffset + cdSize).arrayBuffer());
  const decoder = new TextDecoder("utf-8", { fatal: false });

  let p = 0;
  for (let i = 0; i < entries && p + 46 <= cd.byteLength; i++) {
    if (cd.getUint32(p, true) !== CEN_SIG) break;
    const method = cd.getUint16(p + 10, true);
    let compressedSize = cd.getUint32(p + 20, true);
    const nameLen = cd.getUint16(p + 28, true);
    const extraLen = cd.getUint16(p + 30, true);
    const commentLen = cd.getUint16(p + 32, true);
    let localOffset = cd.getUint32(p + 42, true);
    const name = decoder.decode(new Uint8Array(cd.buffer, cd.byteOffset + p + 46, nameLen));

    // ZIP64 extra field (header id 0x0001) carries the real sizes and offset.
    if (compressedSize === 0xffffffff || localOffset === 0xffffffff) {
      let e = p + 46 + nameLen;
      const end = e + extraLen;
      while (e + 4 <= end) {
        const id = cd.getUint16(e, true);
        const size = cd.getUint16(e + 2, true);
        if (id === 0x0001) {
          let q = e + 4;
          // fields appear only if their 32-bit counterpart was saturated
          if (cd.getUint32(p + 24, true) === 0xffffffff) q += 8;      // uncompressed
          if (compressedSize === 0xffffffff) {
            compressedSize = Number(cd.getBigUint64(q, true));
            q += 8;
          }
          if (localOffset === 0xffffffff) localOffset = Number(cd.getBigUint64(q, true));
          break;
        }
        e += 4 + size;
      }
    }

    p += 46 + nameLen + extraLen + commentLen;

    if (name.endsWith("/")) continue;                 // directory entry
    if (accept && !accept(name)) continue;

    // The local header repeats name/extra with its OWN lengths, so the data offset
    // must be computed from the local header, not the central directory.
    const lh = new DataView(await file.slice(localOffset, localOffset + 30).arrayBuffer());
    const lhNameLen = lh.getUint16(26, true);
    const lhExtraLen = lh.getUint16(28, true);
    const dataStart = localOffset + 30 + lhNameLen + lhExtraLen;
    const raw = new Uint8Array(
      await file.slice(dataStart, dataStart + compressedSize).arrayBuffer());

    let bytes;
    if (method === 0) bytes = raw;
    else if (method === 8) bytes = await inflateRaw(raw);
    else continue;                                    // unsupported compression

    yield { name, bytes };
  }
}

/** Convenience: yield parsed JSON for every *.json entry. */
export async function* readZipJson(file, onProgress) {
  const decoder = new TextDecoder("utf-8", { fatal: false });
  let seen = 0;
  for await (const entry of readZip(file, (n) => n.toLowerCase().endsWith(".json"))) {
    seen++;
    if (onProgress && seen % 250 === 0) onProgress(seen);
    try {
      yield JSON.parse(decoder.decode(entry.bytes));
    } catch {
      // a single malformed advisory must not abort the import
    }
  }
  if (onProgress) onProgress(seen, true);
}
