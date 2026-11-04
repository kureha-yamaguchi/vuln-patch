#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

// H6: ReadCINImage — Cineon CIN format.
//
// Route: build a CIN container IN THE HARNESS (fixed magic 0x80 0x2A 0x5F 0xD7
// plus a plausible header) and splice fuzz bytes into the geometry/offset
// fields.  We then drive it through BlobToImage with an explicit "CIN:" magick
// prefix, so ReadImage dispatches to ReadCINImage instead of the JP2 path.
//
// This opens a NEW route into the shared root-cause region: the CIN reader
// derives image->columns/rows from header fields and copies length-sized pixel
// rows from a blob that we leave short, forcing the same trust-the-header
// overread class without re-finding the JP2 crash.  The entry we use that no
// accepted harness uses is Magick::Image::read(const Blob&) via an explicitly
// magicked CIN blob.

static inline void put_be32(unsigned char *p, uint32_t v)
{
  p[0] = (unsigned char)((v >> 24) & 0xff);
  p[1] = (unsigned char)((v >> 16) & 0xff);
  p[2] = (unsigned char)((v >> 8) & 0xff);
  p[3] = (unsigned char)(v & 0xff);
}

static inline void put_be16(unsigned char *p, uint16_t v)
{
  p[0] = (unsigned char)((v >> 8) & 0xff);
  p[1] = (unsigned char)(v & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  // Need enough fuzz bytes to carve the controlling geometry/offset fields.
  if (size < 16)
    return 0;

  // Carve the controlling fields from the fuzz input.  Give libFuzzer the whole
  // range: do NOT clamp width/height/offset to "safe" values.
  const uint32_t image_offset = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
                                ((uint32_t)data[2] << 16) |
                                ((uint32_t)data[3] << 24);
  const uint32_t width  = (uint32_t)data[4] | ((uint32_t)data[5] << 8) |
                          ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);
  const uint32_t height = (uint32_t)data[8] | ((uint32_t)data[9] << 8) |
                          ((uint32_t)data[10] << 16) |
                          ((uint32_t)data[11] << 24);

  // Build a minimal CIN file-information + image-specification header.  The CIN
  // header is big-endian.  We fill fixed fields that make the reader accept the
  // container, and splice the fuzz-controlled width/height/offset so the
  // declared geometry can exceed the (deliberately short) pixel payload.
  //
  // We size the header buffer to the standard CIN header region (0x800) and
  // then append whatever remaining fuzz bytes we have as the (short) pixel
  // payload.
  const size_t kHeaderSize = 0x800;
  const uint8_t *payload = data + 12;
  const size_t payload_len = size - 12;

  std::vector<unsigned char> buf(kHeaderSize, 0);
  unsigned char *h = buf.data();

  // Magic number (big-endian variant): SMPTE DPX/Cineon marker.
  h[0] = 0x80;
  h[1] = 0x2A;
  h[2] = 0x5F;
  h[3] = 0xD7;

  // Image data offset (offset to first image element) at 0x04.
  put_be32(h + 0x04, image_offset);
  // Generic header length at 0x08, industry header length at 0x0C.
  put_be32(h + 0x08, (uint32_t)kHeaderSize);
  put_be32(h + 0x0C, 0);
  // User-defined header length at 0x10, total file size at 0x14.
  put_be32(h + 0x10, 0);
  put_be32(h + 0x14, (uint32_t)(kHeaderSize + payload_len));

  // --- Image information header (starts at 0x018 in CIN). ---
  // Orientation (byte) at 0x018.
  h[0x18] = 0;
  // Number of channels (byte) at 0x019 -> 3 channels (RGB).
  h[0x19] = 3;

  // Per-channel image element descriptor region begins around 0x020.
  // For each of up to 8 channels there are fields; we set channel 0's
  // pixels-per-line (width) and lines-per-image (height) which ImageMagick's
  // CIN reader uses to derive image->columns / image->rows.
  //
  // Channel array entry layout (24 bytes each) starting at 0x020:
  //   +0  byte   designator byte 0
  //   +1  byte   designator byte 1
  //   +2  byte   bits per pixel
  //   +3  byte   (reserved/filler)
  //   +4  u32    pixels per line
  //   +8  u32    lines per image
  // Fill channel 0.
  unsigned char *ch0 = h + 0x20;
  ch0[0] = 0;
  ch0[1] = 0;
  ch0[2] = 8;   // bits per pixel
  ch0[3] = 0;
  put_be32(ch0 + 4, width);   // pixels per line  (fuzzed)
  put_be32(ch0 + 8, height);  // lines per image  (fuzzed)

  // Also stamp width/height into the image-specification block that some CIN
  // variants read for the overall dimensions (around 0x18C onward in the
  // originator/film info region is unused; we keep dims consistent in the
  // element above which is what the reader consumes).

  // Append the short pixel payload.
  buf.insert(buf.end(), payload, payload + payload_len);

  try {
    // Drive the CIN container through the public Magick++ read(Blob) entry,
    // explicitly tagging the magick so ReadImage dispatches to ReadCINImage.
    Magick::Image image;
    Magick::Blob blob(buf.data(), buf.size());
    image.magick("CIN");
    image.read(blob);
    // Touch the decoded geometry to exercise the derived-dimension path.
    (void)image.columns();
    (void)image.rows();
  } catch (Magick::Exception &) {
    return 0;
  } catch (...) {
    return 0;
  }
  return 0;
}