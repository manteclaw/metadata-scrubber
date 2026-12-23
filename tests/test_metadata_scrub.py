#!/usr/bin/env python3
"""Tests for metadata_scrub.py. Stdlib unittest; synthetic fixtures only.

Run:  python3 -m unittest discover -s tests -v
  or: python3 -m pytest tests/
"""
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import metadata_scrub as ms

try:
    from PIL import Image
    from PIL.PngImagePlugin import PngInfo
    HAVE_PIL = True
except ImportError:
    HAVE_PIL = False

HAVE_FFMPEG = bool(__import__("shutil").which("ffmpeg"))


def make_jpeg_with_exif(path):
    """Synthetic JPEG with Make/Model/DateTime/Artist EXIF (fake values)."""
    im = Image.new("RGB", (8, 8), (200, 30, 30))
    exif = Image.Exif()
    exif[271] = "FakeMake"          # Make
    exif[272] = "FakeModel 3000"    # Model
    exif[306] = "2020:01:02 03:04:05"  # DateTime
    exif[315] = "Fake Artist"       # Artist
    im.save(path, exif=exif.tobytes())


def make_png_with_text(path):
    im = Image.new("RGB", (8, 8), (30, 200, 30))
    info = PngInfo()
    info.add_text("Author", "Fake Author")
    info.add_text("Description", "synthetic fixture")
    im.save(path, pnginfo=info)


@unittest.skipUnless(HAVE_PIL, "Pillow not installed")
class ImageTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dir = Path(self.td.name)

    def tearDown(self):
        self.td.cleanup()

    def test_detect_jpeg_exif_types_only(self):
        p = self.dir / "a.jpg"
        make_jpeg_with_exif(p)
        types = ms.detect(p)
        self.assertIn("exif:Make", types)
        self.assertIn("exif:Model", types)
        # Types only: no fixture values may appear in the report.
        joined = " ".join(types)
        for value in ("FakeMake", "FakeModel", "Fake Artist", "2020"):
            self.assertNotIn(value, joined)

    def test_scrub_jpeg_removes_exif_and_keeps_original(self):
        p = self.dir / "a.jpg"
        make_jpeg_with_exif(p)
        before = p.read_bytes()
        dst = self.dir / "out" / "a.jpg"
        dst.parent.mkdir()
        ms.scrub_image(p, dst)
        self.assertEqual(p.read_bytes(), before, "original must be untouched")
        self.assertEqual(ms.remaining_sensitive(ms.detect(dst)), [])
        with Image.open(dst) as im:
            self.assertEqual(im.size, (8, 8))

    def test_detect_and_scrub_png_text(self):
        p = self.dir / "b.png"
        make_png_with_text(p)
        types = ms.detect(p)
        self.assertTrue(any(t.startswith("png-text:") for t in types), types)
        dst = self.dir / "b-clean.png"
        ms.scrub_image(p, dst)
        self.assertFalse(any(t.startswith("png-text:") for t in ms.detect(dst)))

    def test_clean_image_detects_nothing_sensitive(self):
        p = self.dir / "c.png"
        Image.new("RGB", (4, 4), (0, 0, 0)).save(p)
        self.assertEqual(ms.remaining_sensitive(ms.detect(p)), [])


@unittest.skipUnless(HAVE_PIL, "Pillow not installed")
class ZipTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dir = Path(self.td.name)

    def tearDown(self):
        self.td.cleanup()

    def _make_zip(self):
        img = self.dir / "inner.jpg"
        make_jpeg_with_exif(img)
        zp = self.dir / "bundle.zip"
        with zipfile.ZipFile(zp, "w") as z:
            z.comment = b"synthetic archive comment"
            zi = zipfile.ZipInfo("inner.jpg", date_time=(2021, 5, 4, 3, 2, 1))
            zi.comment = b"entry comment"
            z.writestr(zi, img.read_bytes())
            z.writestr(zipfile.ZipInfo("readme.txt",
                                       date_time=(2021, 5, 4, 3, 2, 1)), "hello")
        return zp

    def test_detect_zip_fields_and_inner_exif(self):
        types = ms.detect(self._make_zip())
        self.assertIn("zip:archive-comment", types)
        self.assertIn("zip:entry-timestamp", types)
        self.assertTrue(any(t.startswith("zip-inner:exif:") for t in types), types)

    def test_scrub_zip_fixed_timestamps_and_inner_scrubbed(self):
        zp = self._make_zip()
        before = zp.read_bytes()
        dst = self.dir / "clean.zip"
        ms.scrub_zip(zp, dst)
        self.assertEqual(zp.read_bytes(), before)
        with zipfile.ZipFile(dst) as z:
            self.assertEqual(z.comment, b"")
            for i in z.infolist():
                self.assertEqual(i.date_time, (1980, 1, 1, 0, 0, 0))
                self.assertEqual(i.comment, b"")
            self.assertEqual(z.read("readme.txt"), b"hello")
            inner = self.dir / "inner-out.jpg"
            inner.write_bytes(z.read("inner.jpg"))
        self.assertEqual(ms.remaining_sensitive(ms.detect(inner)), [])


class PdfTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dir = Path(self.td.name)

    def tearDown(self):
        self.td.cleanup()

    def _make_pdf(self):
        p = self.dir / "doc.pdf"
        p.write_bytes(b"%PDF-1.4\n1 0 obj<</Author(Fake)/Creator(FakeTool)"
                      b"/CreationDate(D:20200101000000)>>endobj\n%%EOF\n")
        return p

    def test_detect_pdf_info_types(self):
        types = ms.detect(self._make_pdf())
        self.assertIn("pdf-info:Author", types)
        self.assertIn("pdf-info:CreationDate", types)

    def test_pdf_held_without_pikepdf(self):
        try:
            import pikepdf  # noqa: F401
            self.skipTest("pikepdf installed; hold path not exercised")
        except ImportError:
            pass
        with self.assertRaises(RuntimeError):
            ms.scrub_pdf(self._make_pdf(), self.dir / "out.pdf")


@unittest.skipUnless(HAVE_FFMPEG, "ffmpeg not installed")
class Mp4Tests(unittest.TestCase):
    def test_scrub_mp4_tags(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            src, dst = d / "v.mp4", d / "v-clean.mp4"
            subprocess.run(["ffmpeg", "-y", "-v", "error", "-f", "lavfi",
                            "-i", "color=red:size=16x16:duration=0.1:rate=5",
                            "-metadata", "title=Synthetic Title",
                            "-metadata", "artist=Fake Artist",
                            "-c:v", "libx264", "-pix_fmt", "yuv420p", str(src)],
                           check=True, capture_output=True, timeout=60)
            self.assertTrue(any("title" in t for t in ms.detect(src)))
            ms.scrub_mp4(src, dst)
            self.assertEqual(ms.remaining_sensitive(ms.detect(dst)), [])


class StateAndCliTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dir = Path(self.td.name)

    def tearDown(self):
        self.td.cleanup()

    def test_state_path_resolution(self):
        self.assertIsNone(ms.state_path(None, no_state=True))
        self.assertIsNone(ms.state_path(""))
        self.assertEqual(ms.state_path("/tmp/x.json"), Path("/tmp/x.json"))
        old = os.environ.get("METADATA_SCRUB_STATE")
        try:
            os.environ["METADATA_SCRUB_STATE"] = "/tmp/env-state.json"
            self.assertEqual(ms.state_path(None), Path("/tmp/env-state.json"))
            os.environ["METADATA_SCRUB_STATE"] = ""
            self.assertIsNone(ms.state_path(None))
        finally:
            if old is None:
                os.environ.pop("METADATA_SCRUB_STATE", None)
            else:
                os.environ["METADATA_SCRUB_STATE"] = old

    def test_cli_check_and_scrub_text_file(self):
        src = self.dir / "note.txt"
        src.write_text("plain text, no metadata container\n")
        state = self.dir / "state.json"
        out = self.dir / "out"
        self.assertEqual(ms.main(["--state", str(state), "check", str(src)]), 0)
        self.assertEqual(ms.main(["--state", str(state), "scrub",
                                  str(out), str(src)]), 0)
        self.assertEqual((out / "note.txt").read_text(), src.read_text())
        saved = json.loads(state.read_text())
        self.assertEqual(len(saved["cleaned_hashes"]), 1)

    def test_cli_missing_file_is_held_exit_2(self):
        rc = ms.main(["--no-state", "check", str(self.dir / "nope.jpg")])
        self.assertEqual(rc, 2)

    @unittest.skipUnless(HAVE_PIL, "Pillow not installed")
    def test_cli_scrub_jpeg_end_to_end(self):
        src = self.dir / "photo.jpg"
        make_jpeg_with_exif(src)
        before = src.read_bytes()
        out = self.dir / "publish"
        rc = ms.main(["--no-state", "scrub", str(out), str(src)])
        self.assertEqual(rc, 0)
        self.assertEqual(src.read_bytes(), before)
        self.assertEqual(ms.remaining_sensitive(ms.detect(out / "photo.jpg")), [])


if __name__ == "__main__":
    unittest.main()
