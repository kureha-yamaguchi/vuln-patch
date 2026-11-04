#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

// H6: Reach ReadCINImage via Magick::Image::read(Blob) by emitting a Cineon
// (CIN) container with the SMPTE DPX/Cineon magic word so SetImageInfo selects
// the CIN coder. The fuzzer owns the geometry and channel-descriptor fields of
// the CINInfo header, which ReadCINImage trusts to size and index its pixel
// buffer -- the same allocate-from-one-field / index-from-another geometry
// assumption as the JP2 crash, in a distinct coder.
//
// This harness takes a NEW route into the region: it does not force the JP2
// magic, it forces the CIN magic. The fuzzer starts "inside" the CIN dialect
// and mutates the header dimensions to overrun the scanline copy.

// Cineon magic (big-endian): 0x80 0x2A 0x5F 0xD7
static const unsigned char kCinMagic[4] = { 0x80, 0x2A, 0x5F, 0xD7 };

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Build a Cineon header skeleton. The Cineon file-info header is 1024 bytes;
  // ReadCINImage parses many 32-bit big-endian fields out of it. We emit a
  // fixed-size header, stamp the magic, and splice fuzz-controlled bytes into
  // the region the fuzzer can reach, then append the remaining payload so the
  // image-data copy has something to read.
  const size_t kHeaderSize = 2048;
  if (size < 8)
    return 0;

  unsigned char *buf = (unsigned char *) malloc(kHeaderSize + size);
  if (buf == nullptr)
    return 0;

  // Zero the header region first so unspecified fields are deterministic.
  memset(buf, 0, kHeaderSize);

  // Magic word at offset 0 selects the CIN coder.
  memcpy(buf, kCinMagic, 4);

  // Cineon file-info header layout (big-endian):
  //   offset 0:   magic (4)
  //   offset 4:   image_offset (4)  -- offset to image data
  //   offset 8:   generic_size (4)
  //   offset 12:  industry_size (4)
  //   offset 16:  user_size (4)
  //   offset 20:  file_size (4)
  //   ...
  // Image-info header begins at offset 200 in Cineon:
  //   offset 200: orientation (1), number_channels (1), ...
  //   per-channel descriptors follow, and width/height live in each channel.
  //
  // Rather than hand-tune every field (which the library may reject in many
  // ways), we let the fuzzer drive the whole header body after the magic.
  // The first fuzz bytes carry the fields that matter; the rest becomes
  // image payload. We give the fuzzer the full range of those dimension
  // bytes (no clamping) so it can produce a geometry that disagrees with the
  // actual available image-data length.

  // Point image_offset at the end of our header so the pixel copy reads from
  // the appended payload region. Store big-endian.
  uint32_t image_offset = (uint32_t) kHeaderSize;
  buf[4] = (unsigned char)((image_offset >> 24) & 0xFF);
  buf[5] = (unsigned char)((image_offset >> 16) & 0xFF);
  buf[6] = (unsigned char)((image_offset >> 8) & 0xFF);
  buf[7] = (unsigned char)(image_offset & 0xFF);

  // Splice fuzz bytes over the header body (from offset 8 onward), leaving the
  // magic and image_offset intact. This lets the fuzzer control orientation,
  // channel count, per-channel bit-depth and the width/height descriptors that
  // ReadCINImage trusts to size and index its scanline buffer.
  size_t body_room = kHeaderSize - 8;
  size_t body_take = size < body_room ? size : body_room;
  memcpy(buf + 8, data, body_take);

  // Append the remaining fuzz bytes as image payload after the header, so the
  // scanline copy has real bytes to walk past when the declared geometry is
  // inconsistent with what's available.
  memcpy(buf + kHeaderSize, data, size);

  Magick::Blob blob(buf, kHeaderSize + size);
  free(buf);

  Magick::Image image;
  try {
    // Force the CIN coder explicitly so SetImageInfo content-sniffing cannot
    // redirect us to another format. This is the new route: no accepted
    // harness drives the CIN decoder.
    image.magick("CIN");
    image.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }
  return 0;
}