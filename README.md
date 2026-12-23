# metadata-scrubber

A pre-publish metadata scrubber: strip location / device / timestamp
metadata from **publish copies only** — originals are never touched — and
get a report that names field **types only, never values**, so the report
itself is safe to share. Anything it cannot clean is **held** (flagged,
exit code 2, no copy written) instead of being shipped as-is.

## Why

Photos carry EXIF (GPS, camera make/model, timestamps, artist), videos
carry container tags, zips carry entry timestamps/comments/permissions and
may contain unscrubbed images, PDFs carry an info dictionary and XMP.
Publishing the original file publishes all of that. This tool makes the
safe path the default path: scrub into a separate output directory, verify
the copy by reading it back, and hold anything that still carries
sensitive field types after scrubbing.

## Install

Requirements:

- Python 3.9+
- [Pillow](https://pypi.org/project/Pillow/) for images:
  `pip install Pillow`
- `ffmpeg` / `ffprobe` on PATH for mp4/mov/m4v (system package)
- Optional: [pikepdf](https://pypi.org/project/pikepdf/) to clean PDFs
  (`pip install pikepdf`). Without it, PDFs with metadata are held — see
  [Honest limits](#honest-limits).

No install step for the tool itself; it is a single file:

```sh
git clone https://github.com/manteclaw/metadata-scrubber.git
cd metadata-scrubber
pip install Pillow
```

## Usage

Report what metadata types a file carries (values are never printed):

```sh
python3 metadata_scrub.py check photo.jpg clip.mp4 bundle.zip doc.pdf
# photo.jpg: types=['exif:Artist', 'exif:DateTime', 'exif:GPSInfo', 'exif:Make', 'exif:Model']
```

Write cleaned copies into an output directory (originals untouched):

```sh
python3 metadata_scrub.py scrub ./publish photo.jpg clip.mp4 bundle.zip
# photo.jpg: types=[...]
#   -> cleaned copy: publish/photo.jpg (read-back types=none)
```

Exit codes: `0` all clear/cleaned, `2` at least one file held or missing
(do not publish those), `64` usage error. That makes it easy to gate a
publish pipeline:

```sh
python3 metadata_scrub.py scrub ./publish dist/* || { echo "held files - not publishing"; exit 1; }
```

### State file

A small JSON state file remembers which field types are routine and the
hashes of already-cleaned copies, so repeat reports highlight only **new**
types (`NEW=[...]`). Default: `~/.metadata-scrub-state.json`. Configure it:

```sh
python3 metadata_scrub.py --state ./scrub-state.json check photo.jpg
METADATA_SCRUB_STATE=./scrub-state.json python3 metadata_scrub.py check photo.jpg
python3 metadata_scrub.py --no-state check photo.jpg   # no state at all
```

## What it covers

| Format | Detection | Scrub |
| --- | --- | --- |
| png / jpg / jpeg / webp / gif / tif / tiff | EXIF incl. GPS IFD, PNG text chunks, image-info keys | Rebuilt from pixels via Pillow; no EXIF/text/info carried over (JPEG re-encoded at quality 95) |
| mp4 / mov / m4v | ffprobe format/stream tags, udta/meta atoms | `ffmpeg -map_metadata -1`, stream copy (no re-encode), faststart |
| zip | Archive/entry comments, extra fields, entry timestamps, unix permissions, **inner-image EXIF** | Rewritten: fixed 1980-01-01 timestamps, no comments/extra, 0644 permissions, inner images scrubbed recursively |
| pdf | Info-dictionary keys (`/Author`, `/Creator`, `/CreationDate`, ...), XMP | With pikepdf: XMP cleared, `/Info` removed. Without pikepdf: **held, not cleaned** |
| anything else (txt, md, csv, code...) | No metadata container | Copied as-is |

After scrubbing, every copy is read back and checked: if a sensitive field
type (gps, author, creator, datetime, device, serial, ...) survives, the
copy is deleted and the file is reported as HELD.

## Honest limits

- **PDFs are hold-not-clean without pikepdf.** There is no safe regex
  rewrite of a PDF info dictionary, so rather than pretend, the tool
  refuses: a PDF carrying info/XMP is held (exit 2) until pikepdf is
  installed. Even with pikepdf, it clears the document info dictionary and
  XMP metadata stream; it does not redact page content, annotations, or
  embedded file attachments.
- **JPEG scrubbing re-encodes** (quality 95) because the image is rebuilt
  from pixels. Visually lossless for most purposes, not bit-identical.
- **Animated/multi-frame images** (animated GIF/WebP, multi-page TIFF) are
  rebuilt from the first frame only. Scrub those another way if animation
  matters.
- **Video:** stream copy preserves the encoded streams; structural
  container atoms (udta/meta) may still exist after scrubbing and are
  reported for visibility but not treated as identity data. Burned-in
  overlays and audio content are, of course, untouched.
- **Zip:** entry names are preserved (rename files before zipping if a name
  itself is sensitive). Nested zips inside a zip are not recursed into.
- Detection is by file extension. A misnamed file (e.g. a JPEG called
  `.txt`) is treated as plain data and copied.
- This strips metadata containers; it does not scan file *content* for
  secrets, faces, license plates, or anything else visible/audible.

## Tests

Synthetic fixtures only (fake EXIF values generated at test time):

```sh
python3 -m unittest discover -s tests -v
# or: python3 -m pytest tests/
```

## License

MIT — see [LICENSE](LICENSE).
