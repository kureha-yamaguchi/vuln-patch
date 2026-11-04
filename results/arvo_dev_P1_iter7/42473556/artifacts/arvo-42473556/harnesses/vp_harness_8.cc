#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// H6: ReadCINImage — drive the Cineon (CIN) coder via Magick::Image::read(Blob).
//
// Root cause under test: a coder allocates a pixel buffer sized from one set of
// header fields, then indexes/fills it using a different geometry derived from
// other header fields.  ReadCINImage reads CINInfo image dimensions and channel
// bit-depths from the file header, computes a scanline length, and copies rows.
// If the declared geometry disagrees with the available bitstream / channel
// descriptors, the row copy overruns — the same "allocate from one dimension,
// index from another" pattern as the JP2 crash.
//
// We build a CIN container in-harness: the magick "SDPX"/"XPDS" magic that the
// CIN coder recognises, then splice the fuzzed bytes into the header so the
// fuzzer owns the image-dimension and channel descriptor fields.  The remainder
// of (data,size) is handed through verbatim so the fuzzer's mutations drive the
// decode.

// Cineon magic (big-endian 0x802A5FD7). The CIN coder keys off this.
static const unsigned char kCinMagic[4] = { 0x80, 0x2A, 0x5F, 0xD7 };

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8)
    return 0;

  // Build a CIN blob: fixed magic so the CIN coder is selected, followed by the
  // fuzzed bytes as the rest of the (header + payload). The fuzzer owns every
  // dimension/channel field inside the header, un-clamped.
  std::string buf;
  buf.reserve(size + sizeof(kCinMagic));
  buf.append(reinterpret_cast<const char *>(kCinMagic), sizeof(kCinMagic));
  buf.append(reinterpret_cast<const char *>(data), size);

  const Magick::Blob blob(buf.data(), buf.size());

  Magick::Image image;
  try {
    // Force the CIN dialect regardless of what SetImageInfo would detect, so
    // the fuzzer starts inside the right coder.
    image.magick("CIN");
    image.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }
  return 0;
}

#include "travis.cc"