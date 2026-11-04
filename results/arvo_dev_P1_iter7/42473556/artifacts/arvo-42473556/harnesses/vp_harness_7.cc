#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

// H6: ReadCINImage — Kodak Cineon (CIN) container.
//
// Root cause under analysis: a decoder allocates a pixel buffer sized from
// one geometry field but indexes it from another (subsampling / dimension
// mismatch), reading past the end. ReadCINImage shares this pattern: it reads
// CINInfo image.channels[].pixels_per_line / lines_per_image and bit depth
// from the header, computes a scanline length, and copies width*height pixels
// trusting the declared geometry. We build a minimal CIN header skeleton that
// makes SetImageInfo/GetMagickInfo select the CIN coder, then splice the
// fuzzer's bytes into the dimension / channel-descriptor fields and hand the
// whole blob to Magick::Image::read(Blob) — a public entry point not used by
// any accepted harness.
//
// The CIN file-information header (big-endian) layout we care about:
//   off 0   : magic 0x802A5FD7 (SDPX/Cineon big-endian marker)
//   off 4   : offset to image data
//   off 8   : generic section header length
//   off 12  : industry-specific header length
//   off 16  : user-defined header length
//   off 20  : total file size
//   ...
//   off 200 : image-information header starts
//     off 200: orientation (1 byte)
//     off 201: number of channels (1 byte)
//     off 202..: per-channel descriptors / white point etc.
//     for channel i, the per-channel block holds designator bytes,
//     bit size, pixels-per-line (u32), lines-per-image (u32).
//
// We let the fuzzer own the channel count and the per-channel geometry so the
// geometry-trust assumption can be violated; the magic/offsets are fixed so the
// coder is reliably selected.

static void put_be32(unsigned char *p, uint32_t v) {
  p[0] = (unsigned char)(v >> 24);
  p[1] = (unsigned char)(v >> 16);
  p[2] = (unsigned char)(v >> 8);
  p[3] = (unsigned char)(v);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static const bool initialized = []() {
    Magick::InitializeMagick(nullptr);
    return true;
  }();
  (void)initialized;

  if (size < 16)
    return 0;

  // Carve the controlling fields explicitly, giving libFuzzer the full range.
  // These are the geometry / channel-descriptor fields whose mismatch is the
  // suspected sibling of the jp2 root cause.
  uint8_t  num_channels      = data[0];                    // violate channel count
  uint8_t  orientation       = data[1];
  uint32_t pixels_per_line   = (uint32_t)data[2]  << 24 | (uint32_t)data[3]  << 16 |
                               (uint32_t)data[4]  << 8  | (uint32_t)data[5];
  uint32_t lines_per_image   = (uint32_t)data[6]  << 24 | (uint32_t)data[7]  << 16 |
                               (uint32_t)data[8]  << 8  | (uint32_t)data[9];
  uint8_t  bits_per_sample   = data[10];
  uint8_t  packing           = data[11];
  uint8_t  designator_lo     = data[12];
  uint8_t  designator_hi     = data[13];

  const uint8_t *payload = data + 14;
  size_t payload_len = size - 14;

  // Build a CIN header skeleton. The image-information header lives at offset
  // 200 in the Cineon file-information header; we size our header generously so
  // ReadCINImage's field reads land inside the geometry fields we control.
  const size_t header_len = 1024;
  std::vector<unsigned char> buf;
  buf.resize(header_len + payload_len);
  std::memset(buf.data(), 0, buf.size());

  unsigned char *h = buf.data();

  // --- File information header ---
  put_be32(h + 0, 0x802A5FD7);                 // magic (big-endian Cineon)
  put_be32(h + 4, (uint32_t)header_len);       // offset to image data
  put_be32(h + 8, 1024);                       // generic section header length
  put_be32(h + 12, 0);                         // industry-specific header len
  put_be32(h + 16, 0);                         // user-defined header len
  put_be32(h + 20, (uint32_t)buf.size());      // total file size

  // --- Image information header (offset 200) ---
  const size_t imgoff = 200;
  h[imgoff + 0] = orientation;                 // orientation
  h[imgoff + 1] = num_channels;                // number of channels (fuzzed)

  // Per-channel descriptor array begins at imgoff+2. Each channel descriptor
  // in Cineon is 28 bytes: designator(2), bits/sample, reserved, pixels/line,
  // lines/image, then min/max/low/high quantities. Populate at least the first
  // few channels with the fuzzer-controlled geometry so the trusted-dimension
  // path uses values that may mismatch the actual payload length.
  const size_t chan_base = imgoff + 2;
  const size_t chan_stride = 28;
  for (size_t c = 0; c < 8; c++) {
    unsigned char *ch = h + chan_base + c * chan_stride;
    if ((chan_base + c * chan_stride + chan_stride) > header_len)
      break;
    ch[0] = designator_hi;                      // byte 0: designator high
    ch[1] = designator_lo;                      // byte 1: designator low
    ch[2] = bits_per_sample;                    // bits per sample
    ch[3] = packing;                            // packing / reserved
    put_be32(ch + 4,  pixels_per_line);         // pixels per line  (width)
    put_be32(ch + 8,  lines_per_image);         // lines per image  (height)
    // remaining fields (min/max/quantity) left zero.
  }

  // Append the fuzzer payload as the image data body.
  if (payload_len)
    std::memcpy(h + header_len, payload, payload_len);

  // Hand the synthesized CIN blob to the public Magick++ read entry point.
  // The ".cin" explicit magick selects the Cineon coder regardless of any
  // ambiguity in SetImageInfo's detection.
  const Magick::Blob blob(buf.data(), buf.size());
  Magick::Image image;
  try {
    image.magick("CIN");
    image.read(blob);
    // Exercise the decoded raster if the coder succeeded, pushing geometry
    // through another consumer path.
    (void)image.columns();
    (void)image.rows();
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }

  return 0;
}