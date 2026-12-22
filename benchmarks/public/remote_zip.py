import argparse
import concurrent.futures as futures
import fnmatch
import io
import os
import struct
import sys
import time
import urllib.request
import zipfile
import zlib

TAIL = 6_000_000
GAP = 400_000
SPAN = 12_000_000
HEADER_SLACK = 1024
ATTEMPTS = 15


def fetch(url, span):
    for attempt in range(ATTEMPTS):
        try:
            request = urllib.request.Request(url, headers={"Range": f"bytes={span}"})
            with urllib.request.urlopen(request, timeout=60) as reply:
                if reply.status != 206:
                    raise OSError(f"range ignored, status {reply.status}")
                body = reply.read()
                sent, total = reply.headers["Content-Range"].split(" ", 1)[1].split("/")
                first, last = map(int, sent.split("-"))
                if len(body) != last - first + 1:
                    raise OSError("short read")
                return first, body, int(total)
        except OSError as error:
            wait = str((getattr(error, "headers", None) or {}).get("Retry-After") or "")
            print(f"retry {attempt + 1} {span}: {error}", file=sys.stderr, flush=True)
            time.sleep(min(60, int(wait) if wait.isdigit() else 2 * (attempt + 1)))
    raise OSError(f"gave up on {span}")


class TailFile(io.RawIOBase):
    def __init__(self, first, body, total):
        self.first, self.body, self.total, self.position = first, body, total, 0

    def seekable(self):
        return True

    def readable(self):
        return True

    def tell(self):
        return self.position

    def seek(self, offset, whence=0):
        self.position = offset + {0: 0, 1: self.position, 2: self.total}[whence]
        return self.position

    def read(self, count=-1):
        if self.position < self.first:
            raise OSError("archive index is larger than the fetched tail")
        start = self.position - self.first
        piece = self.body[start:] if count < 0 else self.body[start:start + count]
        self.position += len(piece)
        return piece


def safe_target(root, name):
    target = os.path.realpath(os.path.join(root, name))
    if not target.startswith(os.path.realpath(root) + os.sep):
        raise ValueError(f"unsafe path in archive: {name}")
    return target


def member_end(info):
    return info.header_offset + 30 + len(info.filename.encode()) + HEADER_SLACK + info.compress_size


def plan(members):
    spans = []
    for info in sorted(members, key=lambda i: i.header_offset):
        last = spans[-1] if spans else None
        if last and info.header_offset - last["end"] < GAP and member_end(info) - last["start"] < SPAN:
            last["members"].append(info)
            last["end"] = max(last["end"], member_end(info))
        else:
            spans.append({"start": info.header_offset, "end": member_end(info), "members": [info]})
    return spans


def unpack(info, body, start):
    at = info.header_offset - start
    if body[at:at + 4] != b"PK\x03\x04":
        raise OSError(f"no local header for {info.filename}")
    name_length, extra_length = struct.unpack("<HH", body[at + 26:at + 30])
    data = at + 30 + name_length + extra_length
    packed = body[data:data + info.compress_size]
    plain = packed if info.compress_type == zipfile.ZIP_STORED else zlib.decompress(packed, -15)
    if zlib.crc32(plain) != info.CRC:
        raise OSError(f"checksum mismatch for {info.filename}")
    return plain


def save(url, total, span, root):
    _, body, _ = fetch(url, f"{span['start']}-{min(total, span['end']) - 1}")
    for info in span["members"]:
        target = safe_target(root, info.filename)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "wb") as sink:
            sink.write(unpack(info, body, span["start"]))
    return len(body), len(span["members"])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("url")
    parser.add_argument("--match", action="append", default=[])
    parser.add_argument("--skip", action="append", default=[])
    parser.add_argument("--out", required=True)
    parser.add_argument("--workers", type=int, default=2)
    args = parser.parse_args()
    first, body, total = fetch(args.url, f"-{TAIL}")
    archive = zipfile.ZipFile(TailFile(first, body, total))
    wanted = [
        info for info in archive.infolist()
        if not info.is_dir()
        and any(fnmatch.fnmatch(info.filename, m) for m in args.match)
        and not any(fnmatch.fnmatch(info.filename, s) for s in args.skip)
        and not (os.path.exists(safe_target(args.out, info.filename)) and os.path.getsize(safe_target(args.out, info.filename)) == info.file_size)
    ]
    spans = plan(wanted)
    print(f"{len(wanted)} files in {len(spans)} requests, {sum(s['end'] - s['start'] for s in spans) / 1e6:.1f} MB", flush=True)
    with futures.ThreadPoolExecutor(args.workers) as pool:
        for size, count in pool.map(lambda s: save(args.url, total, s, args.out), spans):
            print(f"{count} files, {size} bytes", flush=True)
    print("complete", flush=True)


if __name__ == "__main__":
    main()
