#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// H8: ReadAVSImage — AVS X image coder. The AVS reader trusts the first two
// MSB 32-bit longs (width,height) from the file header, then iterates over
// width*height copying pixels from a length-sized buffer. The same class of
// "allocate from one field / index from another geometry" assumption that
// overflows in ReadJP2Image recurs here: nothing cross-checks the declared
// width*height*4 against the available blob bytes.
//
// New route: this harness drives the fuzz bytes through the AVS decoder
// (ReadAVSImage) via Magick++ Image::read on an AVS-forced blob, plus a
// metamorphic/idempotence oracle on the AVS re-encode round-trip. No accepted
// harness drives the AVS dialect nor calls Image::magick()/Image::write(Blob&).

static bool g_init = false;

// Build an AVS X container in the harness: 8-byte MSB width/height header,
// followed by (fuzzer-owned) 32-bit AVS pixels (A,R,G,B per pixel).
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (!g_init) {
    // Magick++ initialises MagickCore lazily on first Image construction;
    // nothing extra needed, but keep a one-time guard for parity/clarity.
    g_init = true;
  }

  // Need at least the 8-byte AVS header's worth of control bytes.
  if (size < 8)
    return 0;

  // Carve the controlling AVS geometry fields from the first 8 fuzz bytes and
  // give libFuzzer the FULL range — do not clamp to "safe" values. These two
  // MSB longs are exactly what ReadAVSImage trusts as width/height.
  const uint8_t *ctrl = data;        // 8 bytes -> width (MSB), height (MSB)
  const uint8_t *payload = data + 8; // remaining bytes -> AVS pixel stream
  const size_t payload_len = size - 8;

  // Emit the AVS container: fixed header (width,height MSB longs) spliced from
  // the fuzz control bytes, then the fuzz payload as the pixel data. This makes
  // the library start inside the AVS dialect rather than having to detect it.
  // Total frame.
  std::vector<uint8_t> frame;
  frame.reserve(8 + payload_len);
  // width/height straight from the fuzzer (big-endian ordering already owned
  // by the raw control bytes).
  frame.insert(frame.end(), ctrl, ctrl + 8);
  frame.insert(frame.end(), payload, payload + payload_len);

  const Magick::Blob in_blob(frame.data(), frame.size());

  Magick::Image image;
  // Force the AVS coder so SetImageInfo does not re-sniff the bytes into some
  // other format; the fuzzer owns the geometry header inside the frame.
  try {
    image.magick("AVS");
  } catch (Magick::Exception &) {
    return 0;
  }

  bool decoded = false;
  try {
    image.read(in_blob);
    decoded = true;
  } catch (Magick::Exception &) {
    decoded = false;
  }

  if (!decoded)
    return 0;

  // Metamorphic / idempotence oracle on the AVS round-trip.
  // For any correct implementation, decoding an image and re-encoding it to the
  // same lossless container, then decoding that again, must yield the same
  // geometry. A geometry that changes across a lossless AVS round-trip means
  // one of the two code paths mis-reads the trusted width/height field — the
  // same root-cause disagreement as the JP2 geometry/index mismatch.
  size_t cols0 = 0, rows0 = 0;
  try {
    cols0 = image.columns();
    rows0 = image.rows();
  } catch (Magick::Exception &) {
    return 0;
  }

  if (cols0 == 0 || rows0 == 0)
    return 0;

  Magick::Blob out_blob;
  try {
    image.magick("AVS");
    image.write(&out_blob);
  } catch (Magick::Exception &) {
    return 0;
  }

  if (out_blob.length() == 0)
    return 0;

  Magick::Image image2;
  try {
    image2.magick("AVS");
    image2.read(out_blob);
  } catch (Magick::Exception &) {
    // A freshly-encoded AVS that the AVS decoder cannot re-read is itself a
    // round-trip inconsistency, but be conservative: only the geometry oracle
    // below reports a genuine disagreement.
    return 0;
  }

  size_t cols1 = 0, rows1 = 0;
  try {
    cols1 = image2.columns();
    rows1 = image2.rows();
  } catch (Magick::Exception &) {
    return 0;
  }

  if (cols1 != 0 && rows1 != 0 && (cols1 != cols0 || rows1 != rows0)) {
    fprintf(stderr,
            "[oracle:avs-roundtrip-geometry] encode/decode geometry disagreed: "
            "orig=%zux%zu reencoded=%zux%zu\n",
            cols0, rows0, cols1, rows1);
    std::abort();
  }

  return 0;
}

#include "travis.cc"