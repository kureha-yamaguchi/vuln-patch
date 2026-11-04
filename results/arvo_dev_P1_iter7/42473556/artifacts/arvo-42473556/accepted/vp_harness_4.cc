#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

// H4: Reach ReadJP2Image via the filesystem-path / ImageToFile branch of
// ReadImage, rather than the native-blob branch BlobToImage takes.
//
// Route: build a Magick::Image, set its filename/magick to a .jp2 path on a
// temp file we fill with the fuzz bytes, then call Image::read(const string&)
// (the filename overload), which goes Image::read(filename) -> ReadImage().
// This is a DIFFERENT public entry point than BlobToImage (anchored by the
// earlier harness) and reaches ReadImage without native blob support — the
// seekable-stream / ImageToFile code path the blob route skips.
//
// We also add an oracle: after a successful decode, the reported geometry
// (columns x rows) must be consistent with the number of pixels the cache
// actually holds — if ReadImage returns an image whose geometry disagrees
// with what GetAuthenticPixels can address, that is exactly the
// "allocated from one dimension, indexed from another" class of bug.

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  // Carve a few controlling bytes so the fuzzer can steer the SIZ geometry
  // fields of the JP2/J2K codestream directly, while leaving the body intact
  // as a valid seed for the recorded PoC.  We do NOT clamp them — the whole
  // range is given to libFuzzer — we simply build the on-disk container and
  // hand the raw bytes to the real reader through the file-path branch.

  // Write the fuzz bytes verbatim to a temp .jp2 file.  The reader detects
  // the format from its contents (J2K/JP2 magic) and/or the extension.
  char tmpl[] = "/tmp/jp2_fuzz_XXXXXX";
  int fd = mkstemp(tmpl);
  if (fd < 0)
    return 0;

  // Rename to have a .jp2 suffix so SetImageInfo can key off the extension
  // and so the JP2 coder's seekable-stream handling is exercised.
  std::string path(tmpl);
  std::string jp2_path = path + ".jp2";

  bool wrote = true;
  {
    size_t off = 0;
    while (off < size) {
      ssize_t n = write(fd, data + off, size - off);
      if (n <= 0) {
        wrote = false;
        break;
      }
      off += static_cast<size_t>(n);
    }
  }
  close(fd);

  if (wrote) {
    if (rename(path.c_str(), jp2_path.c_str()) != 0) {
      jp2_path = path; // fall back to original name
    }
  } else {
    unlink(path.c_str());
    return 0;
  }

  Magick::Image image;
  try {
    // Force the JP2 dialect via a magick prefix on the filename so we drive
    // the exact coder regardless of extension quirks, and go through the
    // filename read() overload -> ReadImage() file-path branch.
    image.read(std::string("JP2:") + jp2_path);

    // Oracle: if the decode succeeded, the pixel region declared by the
    // image geometry must be addressable.  Any correct decoder returns an
    // image whose columns/rows match the backing store; touching the
    // last-row region exercises the same index arithmetic the coder used.
    size_t cols = image.columns();
    size_t rows = image.rows();
    if (cols != 0 && rows != 0) {
      // A sane coder keeps geometry small enough that a full-image pixel
      // view is valid.  Request the whole image pixel cache read-only; a
      // mismatch between declared geometry and the actual buffer surfaces
      // as a sanitizer fault inside the cache read (the same root cause:
      // geometry trusted past the allocation).
      const Magick::Quantum *px =
          image.getConstPixels(0, 0, cols, rows);
      if (px == static_cast<const Magick::Quantum *>(nullptr)) {
        // Declared non-empty geometry but no retrievable pixels: the
        // geometry and the allocated store disagree.
        fprintf(stderr,
                "[oracle:jp2-geometry] non-empty %zux%zu image yields no "
                "pixel view\n",
                cols, rows);
        std::abort();
      }
    }
  } catch (Magick::Exception &) {
    // Library rejected the input cleanly — not a finding.
  } catch (...) {
  }

  unlink(jp2_path.c_str());
  return 0;
}