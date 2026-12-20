import fs from 'node:fs';
import path from 'node:path';
import { ToolInputError } from './errors.mjs';

export class PathError extends ToolInputError {}

const O_DIRECTORY = fs.constants.O_DIRECTORY ?? 0;
const O_NONBLOCK = fs.constants.O_NONBLOCK ?? 0;
const MUTATION_FLAGS = (fs.constants.O_CREAT ?? 0) | (fs.constants.O_TRUNC ?? 0) | (fs.constants.O_APPEND ?? 0);
const UNSAFE_ERROR_MESSAGES = new Map([
  ['ELOOP', 'refusing to follow symlinks'],
  ['ENOTDIR', 'path contains a non-directory component'],
  ['ENXIO', 'path is not a regular file'],
  ['EAGAIN', 'path is not a regular file'],
  ['EISDIR', 'path is not a regular file'],
]);

function isInside(root, candidate) {
  const relative = path.relative(root, candidate);
  return relative === '' || (relative !== '..' && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative));
}

export function assertInsideRoots(roots, real) {
  if (!roots.some((root) => isInside(root, real))) throw new PathError('path is outside MCP_ALLOWED_ROOTS');
}

function unsafeNoFollow(platform, flag) {
  return platform === 'win32' || !flag;
}

function noFollowFlag(platform) {
  const flag = fs.constants.O_NOFOLLOW;
  if (unsafeNoFollow(platform, flag)) {
    throw new PathError('symlink-safe file access is unavailable on this platform');
  }
  return flag;
}

function openedRealPath(fd) {
  try {
    return fs.realpathSync(`/proc/self/fd/${fd}`);
  } catch {
    throw new PathError('cannot verify the opened file path on this platform');
  }
}

function assertFdVerificationAvailable() {
  let fd;
  try {
    fd = fs.openSync('/proc/self/fd', fs.constants.O_RDONLY | O_DIRECTORY);
    if (!openedRealPath(fd)) throw new Error('empty path');
  } catch {
    throw new PathError('cannot verify the opened file path on this platform');
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

function mapUnsafePathError(error) {
  if (error instanceof PathError) return error;
  const message = UNSAFE_ERROR_MESSAGES.get(error?.code);
  return message ? new PathError(message) : error;
}

function assertExistingRegularFile(target) {
  const existing = fs.lstatSync(target, { throwIfNoEntry: false });
  if (!existing || existing.isFile()) return;
  throw new PathError('path is not a regular file');
}

function verifyRegularFileFd(roots, fd) {
  if (!fs.fstatSync(fd).isFile()) throw new PathError('path is not a regular file');
  assertInsideRoots(roots, openedRealPath(fd));
}

export function openInsideRoots(roots, target, { flags = fs.constants.O_RDONLY, mode = 0o644, platform = process.platform } = {}) {
  const noFollow = noFollowFlag(platform);
  if (flags & MUTATION_FLAGS) throw new PathError('creating or mutating files requires a verified parent directory');
  assertFdVerificationAvailable();
  assertExistingRegularFile(target);
  const fd = fs.openSync(target, flags | noFollow | O_NONBLOCK, mode);
  try {
    verifyRegularFileFd(roots, fd);
    return fd;
  } catch (error) {
    fs.closeSync(fd);
    throw error;
  }
}

function isUsablePath(raw) {
  return typeof raw === 'string' && raw.length > 0 && !raw.includes('\0');
}

function toAbsolute(roots, raw) {
  if (!isUsablePath(raw)) throw new PathError('path must be a non-empty string');
  return path.resolve(roots[0], raw);
}

export function resolveExisting(roots, raw) {
  const absolute = toAbsolute(roots, raw);
  let real;
  try {
    real = fs.realpathSync(absolute);
  } catch {
    throw new PathError('path does not exist or is outside MCP_ALLOWED_ROOTS');
  }
  assertInsideRoots(roots, real);
  return real;
}

export function resolveForWrite(roots, raw, platform = process.platform) {
  noFollowFlag(platform);
  assertFdVerificationAvailable();
  const absolute = toAbsolute(roots, raw);
  const missing = [];
  let cursor = absolute;
  let realAncestor;
  for (;;) {
    try {
      realAncestor = fs.realpathSync(cursor);
      break;
    } catch {
      const parent = path.dirname(cursor);
      if (parent === cursor) throw new PathError('no existing parent directory');
      missing.unshift(path.basename(cursor));
      cursor = parent;
    }
  }
  const target = path.join(realAncestor, ...missing);
  assertInsideRoots(roots, target);
  if (missing.length === 0 && fs.lstatSync(target).isDirectory()) throw new PathError('path is a directory');
  return target;
}

function matchingRoot(roots, target) {
  return roots
    .filter((root) => isInside(root, target))
    .sort((left, right) => right.length - left.length)[0] ?? null;
}

function dirOpenFlags(platform) {
  return fs.constants.O_RDONLY | O_DIRECTORY | noFollowFlag(platform) | O_NONBLOCK;
}

function verifyDirectoryFd(roots, fd) {
  if (!fs.fstatSync(fd).isDirectory()) throw new PathError('path is not a directory');
  assertInsideRoots(roots, openedRealPath(fd));
}

function openDirFd(roots, openPath, platform) {
  let fd;
  try {
    fd = fs.openSync(openPath, dirOpenFlags(platform));
  } catch (error) {
    throw mapUnsafePathError(error);
  }
  try {
    verifyDirectoryFd(roots, fd);
    return fd;
  } catch (error) {
    fs.closeSync(fd);
    throw error;
  }
}

function tryOpenChildDir(childPath, platform) {
  try {
    return fs.openSync(childPath, dirOpenFlags(platform));
  } catch (error) {
    if (error?.code === 'ENOENT') return null;
    throw mapUnsafePathError(error);
  }
}

function ensureChildDir(childPath) {
  try {
    fs.mkdirSync(childPath);
  } catch (error) {
    if (error?.code !== 'EEXIST') throw error;
  }
}

function openCreatedChildDir(childPath, platform) {
  try {
    return fs.openSync(childPath, dirOpenFlags(platform));
  } catch (error) {
    throw mapUnsafePathError(error);
  }
}

function openOrCreateChildDir(parentFd, name, roots, platform) {
  const childPath = `/proc/self/fd/${parentFd}/${name}`;
  let fd = tryOpenChildDir(childPath, platform);
  if (fd === null) {
    assertInsideRoots(roots, openedRealPath(parentFd));
    ensureChildDir(childPath);
    fd = openCreatedChildDir(childPath, platform);
  }
  try {
    verifyDirectoryFd(roots, fd);
    return fd;
  } catch (error) {
    fs.closeSync(fd);
    throw error;
  }
}

function targetParts(root, target) {
  const relative = path.relative(root, target);
  if (!relative) throw new PathError('path is a directory');
  const parts = relative.split(path.sep);
  const invalid = parts.some((part) => part === '' || part === '.' || part === '..');
  if (invalid) throw new PathError('invalid path');
  return parts;
}

function openParentDirs(roots, root, parts, platform) {
  let dirFd = openDirFd(roots, root, platform);
  for (const part of parts.slice(0, -1)) {
    try {
      const childFd = openOrCreateChildDir(dirFd, part, roots, platform);
      fs.closeSync(dirFd);
      dirFd = childFd;
    } catch (error) {
      fs.closeSync(dirFd);
      throw error;
    }
  }
  return dirFd;
}

function openFinalFile(roots, dirFd, name, { platform, mode }) {
  assertInsideRoots(roots, openedRealPath(dirFd));
  let fd;
  try {
    fd = fs.openSync(
      `/proc/self/fd/${dirFd}/${name}`,
      fs.constants.O_WRONLY | fs.constants.O_CREAT | noFollowFlag(platform) | O_NONBLOCK,
      mode,
    );
  } catch (error) {
    throw mapUnsafePathError(error);
  }
  try {
    verifyRegularFileFd(roots, fd);
    return fd;
  } catch (error) {
    fs.closeSync(fd);
    throw error;
  }
}

export function openWriteInsideRoots(roots, raw, { platform = process.platform, mode = 0o644 } = {}) {
  const target = resolveForWrite(roots, raw, platform);
  const root = matchingRoot(roots, target);
  if (!root) throw new PathError('path is outside MCP_ALLOWED_ROOTS');
  const parts = targetParts(root, target);
  const dirFd = openParentDirs(roots, root, parts, platform);
  try {
    const fd = openFinalFile(roots, dirFd, parts[parts.length - 1], { platform, mode });
    return { fd, target };
  } finally {
    fs.closeSync(dirFd);
  }
}
