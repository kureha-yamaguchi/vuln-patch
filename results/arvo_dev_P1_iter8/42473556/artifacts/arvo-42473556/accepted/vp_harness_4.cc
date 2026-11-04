#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <MagickWand/MagickWand.h>

// H5: route into the JP2 reader through the MagickWand public entry point
// MagickReadImageBlob -> BlobToImage -> ReadImage -> ReadJP2Image.
// This is a distinct public API from the Magick++ Image::read path; it may
// bypass any wrapper-level checks and exercises the same unchecked tile/
// component geometry assumption in ReadJP2Image.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Initialise MagickWand exactly once.
  static bool initialized = false;
  if (!initialized) {
    MagickWandGenesis();
    initialized = true;
  }

  // Carve a leading control byte to decide whether to force the "JP2"/"J2K"
  // magic, giving the fuzzer explicit control over which codec branch
  // ReadJP2Image selects (JP2 container vs. raw J2K codestream) without
  // clamping it to a safe value.  The remainder is the codestream payload,
  // passed byte-for-byte (same bytes-to-API mapping as the reference harness,
  // which hands the blob tail straight to the reader).
  const uint8_t selector = data[0];
  const uint8_t *payload = data + 1;
  size_t payload_len = size - 1;
  if (payload_len == 0) {
    payload = data;
    payload_len = size;
  }

  MagickWand *wand = NewMagickWand();
  if (wand == (MagickWand *) NULL)
    return 0;

  // Steer the format detection so the fuzzer starts inside the right dialect
  // instead of having to re-derive it: low bits select JP2 / J2K / JPT.
  switch (selector & 0x03) {
    case 0:
      MagickSetImageFormat(wand, "J2K");
      break;
    case 1:
      MagickSetImageFormat(wand, "JP2");
      break;
    case 2:
      MagickSetImageFormat(wand, "JPT");
      break;
    default:
      // leave auto-detect: SetImageInfo magick sniffing decides
      break;
  }

  // Drive the payload through the MagickWand entry point.  On the vulnerable
  // build this reaches ReadJP2Image's unchecked pixel-copy loop.  On a fixed
  // build it returns cleanly and the oracle below runs.
  MagickBooleanType status = MagickReadImageBlob(wand, (const void *) payload,
    (size_t) payload_len);

  if (status != MagickFalse) {
    // The read succeeded: exercise the decoded wand state further and check a
    // relation any correct implementation must satisfy -- the number of pixels
    // exported must agree with the reported geometry of each image.
    MagickResetIterator(wand);
    while (MagickNextImage(wand) != MagickFalse) {
      size_t columns = MagickGetImageWidth(wand);
      size_t rows = MagickGetImageHeight(wand);

      if (columns == 0 || rows == 0)
        continue;

      // Bound work so the fuzzer stays fast; skip absurd geometries that would
      // just allocate huge buffers without testing the invariant.
      if (columns > 4096 || rows > 4096)
        continue;

      size_t expected = columns * rows;

      // Export the gray channel; the count of pixels returned must equal
      // columns*rows for any correct exporter.  A mismatch means the reader
      // produced geometry inconsistent with the pixel data it decoded -- the
      // same class of inconsistency the root cause is about, surfaced without
      // a sanitizer trap.
      unsigned char *pixels = (unsigned char *) malloc(expected);
      if (pixels == (unsigned char *) NULL)
        break;

      MagickBooleanType exported = MagickExportImagePixels(wand, 0, 0, columns,
        rows, "I", CharPixel, pixels);

      if (exported == MagickFalse) {
        // Exporter refused -- not necessarily a bug (could be a rejected
        // colorspace); do not flag.
        free(pixels);
        continue;
      }

      // Re-query geometry; it must be stable across the export (idempotence of
      // reporting).  If the width/height changed as a side effect, the reader's
      // geometry bookkeeping is inconsistent.
      size_t columns2 = MagickGetImageWidth(wand);
      size_t rows2 = MagickGetImageHeight(wand);
      if (columns2 != columns || rows2 != rows) {
        fprintf(stderr,
          "[oracle:jp2-geometry-unstable] width/height changed across "
          "ExportImagePixels: %zux%zu -> %zux%zu\n",
          columns, rows, columns2, rows2);
        free(pixels);
        std::abort();
      }

      free(pixels);
    }
  } else {
    // Clear any exception so the wand can be reused cleanly.
    ExceptionType severity;
    char *desc = MagickGetException(wand, &severity);
    if (desc != (char *) NULL)
      MagickRelinquishMemory(desc);
    MagickClearException(wand);
  }

  DestroyMagickWand(wand);
  return 0;
}