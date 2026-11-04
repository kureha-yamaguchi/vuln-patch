#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

// Helpers to write big-endian integers (Cineon CIN is MSB-first).
static void put_u32(std::vector<unsigned char> &b, size_t off, uint32_t v) {
  if (off + 4 > b.size()) return;
  b[off + 0] = (unsigned char)((v >> 24) & 0xff);
  b[off + 1] = (unsigned char)((v >> 16) & 0xff);
  b[off + 2] = (unsigned char)((v >> 8) & 0xff);
  b[off + 3] = (unsigned char)(v & 0xff);
}

static void put_u16(std::vector<unsigned char> &b, size_t off, uint16_t v) {
  if (off + 2 > b.size()) return;
  b[off + 0] = (unsigned char)((v >> 8) & 0xff);
  b[off + 1] = (unsigned char)(v & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve controlling fields from the first bytes; let libFuzzer own the
  // full range of width/height/offset so it can craft a geometry that
  // overruns the pixel buffer in ReadCINImage.
  if (size < 16)
    return 0;

  // Controlling fields (unclamped - the whole point is a mismatch between
  // declared geometry and available pixel data).
  uint32_t image_offset = *reinterpret_cast<const uint32_t *>(data + 0);
  uint16_t width        = *reinterpret_cast<const uint16_t *>(data + 4);
  uint16_t height       = *reinterpret_cast<const uint16_t *>(data + 6);
  uint8_t  channels     = data[8];
  uint8_t  bits_per_pix = data[9];

  const uint8_t *payload = data + 16;
  size_t payload_len = size - 16;

  // Build a CIN (Cineon) container.  The CIN header layout that
  // ReadCINImage parses:
  //   file info header starts at 0:
  //     [0..3]   magic  = 0x80 0x2A 0x5F 0xD7
  //     [4..7]   image data offset (image_offset)
  //     [8..11]  generic section header length
  //     [12..15] industry specific header length
  //     [16..19] user defined header length
  //     [20..23] file size
  //   image info header begins at offset 0x400 (1024):
  //     [0]      orientation
  //     [1]      number of channels
  //     per-channel descriptors follow...
  //
  // We assemble a buffer large enough to hold the headers, splice the
  // fuzz-controlled geometry into the image-info area, and leave the
  // actual pixel payload short so the row-copy loop reads past it.

  const size_t kFileInfoBase  = 0;
  const size_t kImageInfoBase = 0x400;   // 1024
  const size_t kImageDescBase = kImageInfoBase + 2; // after orientation + channels

  // Minimum container size: enough to hold image info header + a few
  // channel descriptors.  Keep it bounded so the harness stays fast.
  size_t container_min = kImageInfoBase + 2 + 8 * 32 + 16;
  size_t total = container_min + payload_len;
  if (total > (size_t)(1 << 20))
    total = (size_t)(1 << 20); // cap work per input

  std::vector<unsigned char> buf(total, 0);

  // --- File info header ---
  buf[0] = 0x80;
  buf[1] = 0x2A;
  buf[2] = 0x5F;
  buf[3] = 0xD7;
  put_u32(buf, 4, image_offset);            // image data offset (controlled)
  put_u32(buf, 8, 0);                        // generic header length
  put_u32(buf, 12, 0);                       // industry header length
  put_u32(buf, 16, 0);                       // user header length
  put_u32(buf, 20, (uint32_t)buf.size());    // total file size

  // --- Image info header @ 0x400 ---
  buf[kImageInfoBase + 0] = 0;               // orientation
  // number of channels: clamp to something the parser will iterate but
  // keep it fuzz-influenced.
  uint8_t nchan = channels ? channels : 1;
  if (nchan > 8) nchan = 8;
  buf[kImageInfoBase + 1] = nchan;

  // Per-channel image descriptors.  Each channel descriptor in CIN:
  //   [0] byte 0 designator (metric)
  //   [1] byte 1 designator (quantity/type)
  //   [2] bits per pixel
  //   [3] reserved
  //   [4..7]  pixels per line (width)
  //   [8..11] lines per image (height)
  //   ...plus more float fields (we leave as zero)
  // Descriptor stride in the CIN image info header is 28 bytes.
  const size_t kDescStride = 28;
  for (uint8_t c = 0; c < nchan; c++) {
    size_t d = kImageDescBase + (size_t)c * kDescStride;
    if (d + kDescStride > buf.size())
      break;
    buf[d + 0] = 0;                 // designator byte 0
    buf[d + 1] = (c == 0) ? 0 : 1;  // channel type
    buf[d + 2] = bits_per_pix;      // bits per pixel (controlled)
    buf[d + 3] = 0;
    put_u32(buf, d + 4, (uint32_t)width);   // pixels per line  (controlled)
    put_u32(buf, d + 8, (uint32_t)height);  // lines per image  (controlled)
  }

  // Splice the fuzz payload into the pixel-data area at the declared image
  // offset if it lands within the buffer; otherwise append what we can.
  // Leaving the pixel region short vs. the declared width*height forces the
  // row-copy overread (the sibling bug class).
  size_t pix_start;
  if (image_offset < buf.size())
    pix_start = image_offset;
  else
    pix_start = container_min;
  if (pix_start < buf.size() && payload_len > 0) {
    size_t copy = payload_len;
    if (pix_start + copy > buf.size())
      copy = buf.size() - pix_start;
    memcpy(&buf[pix_start], payload, copy);
  }

  // Drive the blob through the Magick++ public entry point that no accepted
  // harness has exercised: Magick::Image::read(const Blob&).  Force the CIN
  // coder via the magick() setter so SetImageInfo selects ReadCINImage.
  try {
    Magick::Blob blob(buf.data(), buf.size());
    Magick::Image image;
    image.magick("CIN");
    image.read(blob);
    // Touch decoded geometry to exercise the pixel cache paths too.
    (void)image.columns();
    (void)image.rows();
  } catch (Magick::Exception &) {
    return 0;
  } catch (...) {
    return 0;
  }
  return 0;
}

#include "travis.cc"