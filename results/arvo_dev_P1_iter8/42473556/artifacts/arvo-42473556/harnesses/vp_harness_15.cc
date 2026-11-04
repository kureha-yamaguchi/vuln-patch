#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

// H10: ReadARTImage via Magick::Image::read(Blob) -> BlobToImage -> ReadImage
//      -> ReadARTImage.
//
// ART (PFS / 1st Publisher) header layout consumed by coders/art.c:
//     ReadBlobLSBShort()            (skip)
//     columns = ReadBlobLSBShort()
//     ReadBlobLSBShort()            (skip)
//     rows    = ReadBlobLSBShort()
//     ... then a 1-bit bitmap payload.
//
// The reader trusts the header-declared columns/rows against the supplied
// pixel data: SetImageExtent(columns,rows) then it reads `length` bytes per
// row from the blob. A declared geometry that the payload cannot satisfy is
// the same trust-the-header overread class as the JP2 tile-component crash.
//
// We own columns/rows from the fuzz bytes (whole 16-bit range, not clamped)
// and splice them into the fixed ART container, so the fuzzer starts inside
// the ART dialect. We force the format via a blob with the "ART:" magick
// prefix through the ImageInfo filename / Magick++ magick.

static void InitOnce() {
  static bool initialised = false;
  if (!initialised) {
    // Magick++ auto-initialises on first use of Blob/Image; nothing special
    // needed here, but keep the hook for symmetry.
    initialised = true;
  }
}

static inline void PutLSBShort(std::vector<unsigned char> &v, uint16_t value) {
  v.push_back(static_cast<unsigned char>(value & 0xFF));
  v.push_back(static_cast<unsigned char>((value >> 8) & 0xFF));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  InitOnce();

  // Need at least 4 bytes for columns + rows controlling fields.
  if (size < 4)
    return 0;

  // Carve the controlling geometry fields explicitly, full 16-bit range.
  const uint16_t columns =
      static_cast<uint16_t>(data[0] | (static_cast<uint16_t>(data[1]) << 8));
  const uint16_t rows =
      static_cast<uint16_t>(data[2] | (static_cast<uint16_t>(data[3]) << 8));

  // Remaining bytes are the (possibly truncated) bitmap payload.
  const uint8_t *payload = data + 4;
  const size_t payload_len = size - 4;

  // Build the ART container in the harness:
  //   skip-short, columns-short, skip-short, rows-short, then payload.
  std::vector<unsigned char> art;
  art.reserve(8 + payload_len);
  PutLSBShort(art, 0x0000);  // skip field
  PutLSBShort(art, columns); // columns (fuzzer-owned)
  PutLSBShort(art, 0x0000);  // skip field
  PutLSBShort(art, rows);    // rows (fuzzer-owned)
  if (payload_len != 0)
    art.insert(art.end(), payload, payload + payload_len);

  // Route 1 (new route): drive the ART blob through the Magick++
  // Image::read(const Blob&) entry point, which no accepted harness calls.
  // Force the ART coder via the magick override on the Blob/Image.
  try {
    Magick::Blob blob(art.data(), art.size());
    Magick::Image image;
    image.magick("ART");
    image.fileName("ART:");
    image.read(blob);
  } catch (Magick::Exception &) {
    // Library-signalled error; expected for malformed/truncated input.
  } catch (...) {
    // Swallow any other library exception so it is never a harness fault.
  }

  return 0;
}

#include "travis.cc"