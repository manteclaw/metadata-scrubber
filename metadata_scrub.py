#!/usr/bin/env python3
"""Pre-publish metadata scrubber.

Strips location/device/timestamp metadata from PUBLISH COPIES only.
Originals are never modified. Reports field TYPES only, never values,
so a report can be shared without leaking what was in the metadata.
Uncleanable files are held (exit 2, flagged), never shipped as-is.

Usage:
  metadata_scrub.py [--state PATH] check <file...>          # report types only
  metadata_scrub.py [--state PATH] scrub <outdir> <file...> # cleaned copies

Covers png/jpg/jpeg/webp/gif/tiff (Pillow), mp4/mov/m4v (ffmpeg stream copy),
zip (rewrite: fixed 1980 timestamps, no comment/extra fields, inner images
scrubbed recursively), and pdf (cleaned only when pikepdf is installed;
otherwise a PDF carrying an info dictionary / XMP is HELD, not cleaned --
see README "Honest limits").

State: a JSON file remembers routine field types and cleaned-file hashes so
repeat reports highlight only new types. Default path is
~/.metadata-scrub-state.json; override with --state PATH or the
METADATA_SCRUB_STATE environment variable. Use --state '' (empty) or
--no-state to disable state entirely.

Exit codes: 0 = all clear/cleaned, 2 = at least one file held or missing,
64 = usage error.
"""
import argparse
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

DEFAULT_STATE = Path.home() / ".metadata-scrub-state.json"
SENSITIVE_HINTS = ("gps", "location", "make", "model", "datetime", "date", "time",
                   "artist", "author", "creator", "software", "host", "device",
                   "serial", "comment", "description", "title", "producer")
IMAGE_EXTS = (".png", ".jpg", ".jpeg", ".webp", ".gif", ".tif", ".tiff")
VIDEO_EXTS = (".mp4", ".mov", ".m4v")


def state_path(cli_value=None, no_state=False):
    """Resolve the state-file path: --no-state > --state > env > default."""
    if no_state:
        return None
    if cli_value is not None:
        return Path(cli_value).expanduser() if cli_value else None
    env = os.environ.get("METADATA_SCRUB_STATE")
    if env is not None:
        return Path(env).expanduser() if env else None
    return DEFAULT_STATE


def load_state(path):
    if path is None:
        return {"routine_types": [], "cleaned_hashes": []}
    try:
        data = json.loads(Path(path).read_text())
        return {"routine_types": list(data.get("routine_types", [])),
                "cleaned_hashes": list(data.get("cleaned_hashes", []))}
    except Exception:
        return {"routine_types": [], "cleaned_hashes": []}


def save_state(path, state):
    if path is None:
        return
    path = Path(path)
    if path.parent and str(path.parent) not in ("", "."):
        path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, indent=1))


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


# ---------- detection (types only, never values) ----------
def detect_image(p):
    from PIL import Image
    from PIL.ExifTags import TAGS, GPSTAGS
    types = []
    with Image.open(p) as im:
        ex = im.getexif()
        for tag_id in ex.keys():
            types.append("exif:" + str(TAGS.get(tag_id, tag_id)))
            if tag_id == 0x8825:  # GPSInfo IFD
                try:
                    for g in ex.get_ifd(0x8825).keys():
                        types.append("exif:gps:" + str(GPSTAGS.get(g, g)))
                except Exception:
                    types.append("exif:gps:unreadable")
        for k in (im.info or {}):
            if k not in ("icc_profile", "dpi", "jfif", "jfif_version",
                         "jfif_unit", "jfif_density", "transparency",
                         "duration", "loop", "background"):
                types.append("image-info:" + str(k))
        if im.format == "PNG":
            for k in (getattr(im, "text", None) or {}):
                types.append("png-text:" + str(k))
    return sorted(set(types))


def detect_mp4(p):
    types = []
    try:
        out = subprocess.run(["ffprobe", "-v", "quiet", "-show_entries",
                              "format_tags:stream_tags", "-of", "json", str(p)],
                             capture_output=True, text=True, timeout=30)
        d = json.loads(out.stdout or "{}")
        for k in (d.get("format", {}).get("tags") or {}):
            types.append("mp4-tag:" + k)
        for s in d.get("streams", []):
            for k in (s.get("tags") or {}):
                if k != "language":
                    types.append("mp4-stream-tag:" + k)
    except Exception:
        types.append("mp4:probe-failed")
    # Structural atoms: reported for visibility, not treated as identity data
    # by the post-scrub read-back check.
    data = Path(p).read_bytes()[:200000]
    if b"udta" in data or b"\xa9too" in data or b"meta" in data:
        types.append("mp4:udta/meta-atom")
    return sorted(set(types))


def detect_pdf(p):
    data = Path(p).read_bytes()
    types = []
    for key in (b"/Author", b"/Creator", b"/Producer", b"/CreationDate",
                b"/ModDate", b"/Title", b"/Keywords", b"/Trapped"):
        if key in data:
            types.append("pdf-info:" + key.decode()[1:])
    if b"<x:xmpmeta" in data or b"rdf:RDF" in data:
        types.append("pdf:xmp")
    return sorted(set(types))


def detect_zip(p):
    types = []
    with zipfile.ZipFile(p) as z:
        if z.comment:
            types.append("zip:archive-comment")
        for i in z.infolist():
            if i.comment:
                types.append("zip:entry-comment")
            if i.extra:
                types.append("zip:extra-field")
            if i.date_time != (1980, 1, 1, 0, 0, 0):
                types.append("zip:entry-timestamp")
            if i.create_system == 3 and (i.external_attr >> 16) & 0o777 not in (0, 0o644, 0o755):
                types.append("zip:unix-permissions")
            # Inner images can carry EXIF even when the archive itself looks
            # clean; surface that so `check` does not give a false all-clear.
            if Path(i.filename).suffix.lower() in IMAGE_EXTS:
                try:
                    with tempfile.NamedTemporaryFile(
                            suffix=Path(i.filename).suffix.lower(), delete=False) as tf:
                        tf.write(z.read(i.filename))
                        tmp = Path(tf.name)
                    try:
                        for t in detect_image(tmp):
                            types.append("zip-inner:" + t)
                    finally:
                        tmp.unlink(missing_ok=True)
                except Exception:
                    types.append("zip-inner:unreadable-image")
    return sorted(set(types))


def detect(p):
    ext = Path(p).suffix.lower()
    if ext in IMAGE_EXTS:
        return detect_image(p)
    if ext in VIDEO_EXTS:
        return detect_mp4(p)
    if ext == ".pdf":
        return detect_pdf(p)
    if ext == ".zip":
        return detect_zip(p)
    return []  # text/code/csv: no embedded metadata container


# ---------- scrubbing (publish copy only) ----------
def scrub_image(src, dst):
    from PIL import Image
    src, dst = Path(src), Path(dst)
    with Image.open(src) as im:
        im.load()
        # Rebuild from pixels only: no exif/text/info is carried over.
        # Palette/alpha modes are converted first so the copy stays faithful.
        work = im
        if work.mode == "P":
            work = work.convert("RGBA" if "transparency" in im.info else "RGB")
        clean = Image.new(work.mode, work.size)
        clean.putdata(list(work.getdata()))
        kw = {}
        if dst.suffix.lower() in (".jpg", ".jpeg"):
            if clean.mode in ("RGBA", "LA", "P"):
                clean = clean.convert("RGB")
            kw = {"quality": 95}
        clean.save(dst, **kw)


def scrub_mp4(src, dst):
    r = subprocess.run(["ffmpeg", "-y", "-v", "error", "-i", str(src),
                        "-map_metadata", "-1",
                        "-fflags", "+bitexact", "-flags:v", "+bitexact",
                        "-flags:a", "+bitexact", "-c", "copy",
                        "-movflags", "+faststart", str(dst)],
                       capture_output=True, text=True, timeout=300)
    if r.returncode != 0:
        raise RuntimeError("ffmpeg failed")


def scrub_zip(src, dst):
    with zipfile.ZipFile(src) as zin, \
            zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as zout:
        for i in zin.infolist():
            data = zin.read(i.filename)
            ext = Path(i.filename).suffix.lower()
            if ext in IMAGE_EXTS:
                with tempfile.TemporaryDirectory() as td:
                    tmp_in = Path(td) / ("in" + ext)
                    tmp_out = Path(td) / ("out" + ext)
                    tmp_in.write_bytes(data)
                    scrub_image(tmp_in, tmp_out)
                    data = tmp_out.read_bytes()
            zi = zipfile.ZipInfo(i.filename, date_time=(1980, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            zout.writestr(zi, data)


def scrub_pdf(src, dst):
    try:
        import pikepdf
    except ImportError:
        raise RuntimeError("pikepdf unavailable: pdf held, not shipped")
    with pikepdf.open(src) as pdf:
        with pdf.open_metadata() as m:
            m.clear()
        if "/Info" in pdf.trailer:
            del pdf.trailer["/Info"]
        pdf.save(dst)


SCRUBBERS = {ext: scrub_image for ext in IMAGE_EXTS}
SCRUBBERS.update({ext: scrub_mp4 for ext in VIDEO_EXTS})
SCRUBBERS[".zip"] = scrub_zip
SCRUBBERS[".pdf"] = scrub_pdf


def remaining_sensitive(types):
    """Types that must not survive a scrub. Structural mp4 atoms excluded."""
    return [t for t in types
            if any(s in t.lower() for s in SENSITIVE_HINTS)
            and not t.startswith("mp4:udta")]


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="metadata_scrub.py",
        description="Strip metadata from publish copies; originals untouched. "
                    "Reports field types only, never values.")
    parser.add_argument("--state", default=None, metavar="PATH",
                        help="state file path (default ~/.metadata-scrub-state.json, "
                             "or $METADATA_SCRUB_STATE; empty string disables)")
    parser.add_argument("--no-state", action="store_true",
                        help="do not read or write any state file")
    sub = parser.add_subparsers(dest="mode")
    p_check = sub.add_parser("check", help="report metadata field types only")
    p_check.add_argument("files", nargs="+")
    p_scrub = sub.add_parser("scrub", help="write cleaned copies to OUTDIR")
    p_scrub.add_argument("outdir")
    p_scrub.add_argument("files", nargs="+")
    args = parser.parse_args(argv)
    if not args.mode:
        parser.print_help()
        return 64

    spath = state_path(args.state, args.no_state)
    state = load_state(spath)
    held = []
    outdir = None
    if args.mode == "scrub":
        outdir = Path(args.outdir)
        outdir.mkdir(parents=True, exist_ok=True)

    for f in args.files:
        p = Path(f)
        if not p.is_file():
            print(f"{p}: MISSING")
            held.append(str(p))
            continue
        h = sha(p)
        try:
            types = detect(p)
        except Exception as e:
            print(f"{p}: HELD (detect failed: {type(e).__name__})")
            held.append(str(p))
            continue
        new_types = [t for t in types if t not in state["routine_types"]]
        print(f"{p}: types={types or 'none'}" +
              (f" NEW={new_types}" if new_types else "") +
              (" already-clean-hash" if h in state["cleaned_hashes"] else ""))
        if args.mode == "scrub":
            dst = outdir / p.name
            ext = p.suffix.lower()
            try:
                if ext in SCRUBBERS and (types or ext == ".zip"):
                    # Zip is always rewritten: inner images may carry EXIF
                    # even when archive-level fields look clean.
                    SCRUBBERS[ext](p, dst)
                else:
                    shutil.copyfile(p, dst)
                remaining = remaining_sensitive(detect(dst))
                if remaining:
                    print(f"  -> HELD: still carries {remaining}")
                    held.append(str(p))
                    dst.unlink(missing_ok=True)
                    continue
                if sha(dst) not in state["cleaned_hashes"]:
                    state["cleaned_hashes"].append(sha(dst))
                print(f"  -> cleaned copy: {dst} (read-back types={detect(dst) or 'none'})")
            except Exception as e:
                print(f"  -> HELD ({e})")
                held.append(str(p))
                dst.unlink(missing_ok=True)
        state["routine_types"] = sorted(set(state["routine_types"]) | set(types))

    save_state(spath, state)
    if held:
        print("HELD from publishing:", held)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
