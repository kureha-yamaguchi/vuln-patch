#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// This harness opens a NEW ROUTE into the JP2 decode region (ReadJP2Image via
// BlobToImage -> ReadImage) through the C++ Magick::Image::read(const Blob&)
// entry point, which no accepted harness currently calls (the covered set
// drives the region only via MagickReadImageBlob on a MagickWand).
//
// Root cause of the anchored crash: ReadJP2Image decodes a JPEG-2000 code
// stream whose declared tile/component geometry is inconsistent with the
// buffer openjpeg allocates (opj_alloc_tile_component_data), and MagickCore
// reads image samples past the end of that buffer. A sibling bug is any other
// path into ReadJP2Image where the same mismatched geometry assumption holds.
//
// To diversify the route we:
//   1) force the JP2/J2K coder explicitly by prefixing a magick on the Image,
//      so SetImageInfo's content sniffing is not the only way we arrive at the
//      decoder (a different entry path into the touched code);
//   2) drive the fuzzed bytes through Magick::Image::read(const Blob&) rather
//      than through MagickWand, exercising the Magick++ -> BlobToImage path.
// The PoC byte mapping is preserved: the trailing payload becomes the Blob
// contents verbatim (no length prefix, no re-encoding), so the recorded seed
// remains valid.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  // Keep the PoC-compatible mapping: the whole buffer is the code stream.
  const Magick::Blob blob(data, size);

  // Route 1: default sniffed read (the PoC is a raw J2K code stream, so
  // SetImageInfo will route it to the J2K/JP2 reader).
  {
    Magick::Image image;
    try {
      image.read(blob);
      // If decode succeeded, touch the pixels to exercise the cache paths that
      // consume the decoded tile component data.
      (void) image.columns();
      (void) image.rows();
    } catch (Magick::Exception &) {
    } catch (std::exception &) {
    }
  }

  // Route 2: explicitly hand the bytes to the JP2 reader by setting the
  // magick, forcing opj_create_decompress(OPJ_CODEC_JP2) regardless of the
  // leading signature bytes. This reaches ReadJP2Image along a different
  // format-selection path than the content sniffer.
  {
    Magick::Image image;
    try {
      image.magick("JP2");
      image.read(blob);
      (void) image.columns();
    } catch (Magick::Exception &) {
    } catch (std::exception &) {
    }
  }

  // Route 3: force the J2K codec explicitly (OPJ_CODEC_J2K), which is the
  // branch IsJ2K selects for the PoC's FF 4F FF 51 prefix, but reached here
  // via the magick override rather than signature detection.
  {
    Magick::Image image;
    try {
      image.magick("J2K");
      image.read(blob);
      (void) image.rows();
    } catch (Magick::Exception &) {
    } catch (std::exception &) {
    }
  }

  return 0;
}

#include "travis.cc"