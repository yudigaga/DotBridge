const reservedName = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/iu;
const privateName = /(?:^|[. _-])(?:\.?(?:env|netrc)|id[_-](?:rsa|ecdsa|ed25519)|private[ _-]?keys?|api[ _-]?keys?|signing[ _-]?keys?|credentials?|secrets?|access[ _-]?tokens?|refresh[ _-]?tokens?|bot[ _-]?tokens?|tokens?|passwords?)(?:[. _-]|$)/iu;
const blockedPathCharacters = /[/\\\p{C}\p{Zl}\p{Zp}:*?"<>|]/u;

const groups = {
  image: {
    '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.gif': 'image/gif',
    '.webp': 'image/webp', '.bmp': 'image/bmp', '.tif': 'image/tiff', '.tiff': 'image/tiff',
    '.heic': 'image/heic', '.heif': 'image/heif', '.avif': 'image/avif',
  },
  archive: {
    '.log': 'text/plain', '.zip': 'application/zip', '.7z': 'application/x-7z-compressed',
    '.rar': 'application/vnd.rar', '.tar': 'application/x-tar', '.gz': 'application/gzip',
    '.tgz': 'application/gzip', '.tar.gz': 'application/gzip', '.bz2': 'application/x-bzip2',
    '.tar.bz2': 'application/x-bzip2', '.xz': 'application/x-xz', '.tar.xz': 'application/x-xz',
  },
  file: {
    '.pdf': 'application/pdf', '.doc': 'application/msword',
    '.docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    '.xlsx': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    '.pptx': 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
    '.xls': 'application/vnd.ms-excel', '.ppt': 'application/vnd.ms-powerpoint',
    '.odt': 'application/vnd.oasis.opendocument.text', '.ods': 'application/vnd.oasis.opendocument.spreadsheet',
    '.odp': 'application/vnd.oasis.opendocument.presentation', '.rtf': 'application/rtf',
    '.txt': 'text/plain', '.md': 'text/markdown', '.csv': 'text/csv', '.tsv': 'text/tab-separated-values',
    '.json': 'application/json', '.jsonl': 'application/x-ndjson', '.ndjson': 'application/x-ndjson',
    '.xml': 'application/xml', '.yaml': 'application/yaml', '.yml': 'application/yaml',
    '.aac': 'audio/aac', '.flac': 'audio/flac', '.m4a': 'audio/mp4', '.mp3': 'audio/mpeg',
    '.ogg': 'audio/ogg', '.oga': 'audio/ogg', '.opus': 'audio/ogg', '.wav': 'audio/wav', '.wma': 'audio/x-ms-wma',
    '.avi': 'video/x-msvideo', '.mkv': 'video/x-matroska', '.mov': 'video/quicktime', '.mp4': 'video/mp4',
    '.m4v': 'video/mp4', '.mpeg': 'video/mpeg', '.mpg': 'video/mpeg', '.webm': 'video/webm',
    '.wmv': 'video/x-ms-wmv', '.3gp': 'video/3gpp',
  },
};

const types = new Map(Object.entries(groups).flatMap(([kind, group]) => Object.entries(group).map(
  ([extension, mimeType]) => [extension, Object.freeze({ extension, mimeType, kind })]
)));
export const commonAttachmentMimeTypes = Object.freeze([...new Set([...types.values()].map(type => type.mimeType))]);

export function isCommonAttachmentFileName(name) {
  if (typeof name !== 'string' || !name.length || name.length > 180 || name !== name.trim() ||
      name.startsWith('.') || blockedPathCharacters.test(name)) return false;
  let length = 0;
  for (const character of name) {
    const code = character.codePointAt(0);
    length += code < 0x80 ? 1 : code < 0x800 ? 2 : code < 0x10000 ? 3 : 4;
  }
  if (length > 180) return false;
  const comparable = name.normalize('NFKC');
  return !comparable.startsWith('.') && !blockedPathCharacters.test(comparable) &&
    !reservedName.test(comparable) && !privateName.test(comparable);
}

export function commonAttachmentType(name) {
  if (!isCommonAttachmentFileName(name)) return null;
  const lower = name.toLowerCase();
  const dot = lower.lastIndexOf('.');
  if (dot <= 0) return null;
  const previous = lower.lastIndexOf('.', dot - 1);
  return (previous > 0 ? types.get(lower.slice(previous)) : undefined) ?? types.get(lower.slice(dot)) ?? null;
}
