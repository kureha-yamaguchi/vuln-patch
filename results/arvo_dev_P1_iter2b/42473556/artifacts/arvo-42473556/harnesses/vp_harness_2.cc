#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// A distinct route into BlobToImage -> ReadImage -> ReadJP2Image:
// instead of letting SetImageInfo content-sniff the format, we force the
// coder via Image::magick() / magick-prefixed reads, and we drive the
// decoded result through pixel access and a second (re-entrant) read.
// This exercises AcquireImage/OpenBlob/ReadBlob/GetBlobSize and the
// post-decode image handling along a call order the generic crop harness
// never used.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1)
    return 0;

  // Carve a one-byte selector to pick which explicit JPEG2000 flavour we
  // ask the reader for. All of them funnel into ReadJP2Image, but via
  // different magick -> opj_create_decompress branches inside the coder.
  const uint8_t selector = data[0] % 3;
  const char *magick;
  switch (selector) {
    case 0: magick = "JP2"; break;
    case 1: magick = "J2K"; break;
    default: magick = "JPT"; break;
  }

  // Payload is the remainder; this preserves the reference harness's raw
  // bytes-to-Blob mapping (minus a single selector byte, which the fuzzer
  // will learn to fix). The recorded PoC's codestream bytes flow through
  // unchanged into the JP2 reader.
  const uint8_t *payload = data + 1;
  const size_t payload_size = size - 1;
  if (payload_size == 0)
    return 0;

  const Magick::Blob blob(payload, payload_size);

  // Route 1: explicitly-typed read. Setting magick() makes BlobToImage skip
  // content sniffing and dispatch straight to the JP2/J2K/JPT coder, reaching
  // ReadJP2Image through a format-forced path.
  try {
    Magick::Image image;
    image.magick(magick);
    image.read(blob);

    // Drive the decoded image deeper: touch geometry and force a pixel
    // realisation. On the vulnerable build the crash happens inside read();
    // on a fixed build this exercises post-decode handling the crop harness
    // did not.
    size_t w = image.columns();
    size_t h = image.rows();
    if (w != 0 && h != 0) {
      // Bounded work to avoid pathological memory use on huge dimensions.
      if (w <= 4096 && h <= 4096) {
        image.modifyImage();
        (void) image.depth();
        // Re-entrant / idempotent-style second read of the same blob into a
        // fresh image, with the same forced coder. A correct reader must
        // produce the same dimensions for identical input+format.
        Magick::Image image2;
        image2.magick(magick);
        image2.read(blob);
        if (image2.columns() != w || image2.rows() != h) {
          fprintf(stderr,
                  "[oracle:jp2-reread] dimensions differ between identical "
                  "reads: %zux%zu vs %zux%zu\n",
                  w, h, image2.columns(), image2.rows());
          std::abort();
        }
      }
    }
  } catch (Magick::Exception &) {
    // Library rejected the input; not a finding.
  } catch (std::exception &) {
    // Non-Magick std exceptions are also not sanitizer findings.
  }

  // Route 2: a second entry that does NOT force the magick, letting the
  // reader's own content sniffing choose the coder from the raw bytes. This
  // re-enters BlobToImage/ReadImage via SetImageInfo's detection path, a
  // different dispatch than Route 1, with the PoC bytes still intact.
  try {
    Magick::Image image;
    image.read(blob);
  } catch (Magick::Exception &) {
  } catch (std::exception &) {
  }

  return 0;
}

#include "travis.cc"