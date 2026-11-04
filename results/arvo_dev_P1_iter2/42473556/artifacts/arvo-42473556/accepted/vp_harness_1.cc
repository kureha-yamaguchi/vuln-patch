#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// Anchor: drive the raw fuzz bytes straight into Magick::Image::read(const Blob&),
// which calls BlobToImage -> ReadImage -> ReadJP2Image.  The recorded PoC is a raw
// JP2/J2K codestream (starts with ff 4f ff 51 ...), so we must hand the bytes to the
// blob reader WITHOUT a length prefix or any re-encoding, exactly as the format
// detector expects.  The reference harness consumed 4 bytes for width/height before
// building the blob; here we feed the WHOLE buffer so the JP2 magic sits at offset 0,
// giving the seeded PoC a clean path into the codec.
//
// EXPLORE: rather than following read() with crop() (what the original target did),
// we drive the already-parsed image through several alternate consumer paths that the
// crop fuzzer never exercised:
//   - explicit magick hints ("JP2", "J2K", "JPT") so ReadJP2Image picks each of its
//     three opj_create_decompress() branches (OPJ_CODEC_JP2 / J2K / JPT);
//   - ping() mode, which flips image->ping and sends ReadJP2Image down a different
//     decode branch (opj_read_header only, skipping opj_decode);
//   - a sub-image / scene selection, which makes ReadJP2Image take the
//     opj_get_decoded_tile() path -- the exact call chain (decode_tile ->
//     opj_alloc_tile_component_data) named in the allocation stack of the crash.
// Each path re-reaches the faulting region through a door the fix may not have shut.

static void drive(const uint8_t *data, size_t size, const char *magick,
                  bool ping, bool pickScene) {
  try {
    Magick::Blob blob(data, size);
    Magick::Image image;
    if (magick != nullptr)
      image.magick(magick);
    if (ping)
      image.ping(blob);
    else
      image.read(blob);

    if (pickScene) {
      // Request a specific tile/scene: this steers ReadJP2Image into the
      // opj_get_decoded_tile() branch, matching the allocation call stack.
      Magick::Image sub;
      if (magick != nullptr)
        sub.magick(magick);
      sub.subImage(0);
      sub.subRange(1);
      sub.read(blob);
      (void) sub.columns();
      (void) sub.rows();
    }

    // Touch decoded pixels so the cache actually materialises the frame.
    (void) image.columns();
    (void) image.rows();
  } catch (Magick::Exception &) {
    // Library-rejected input is not a bug.
  } catch (std::exception &) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Use the first byte to select which route into ReadJP2Image we exercise this
  // run; the remaining bytes (or the whole buffer) are the codestream.  The seed
  // PoC survives this: with its leading 0xff the selector lands on a plain read,
  // and the blob still begins with the JP2 magic because we never strip bytes.
  uint8_t selector = data[0];

  // Most-direct anchor: entire buffer as the blob, format auto-detected.
  // This is the closest analogue to the reference harness's image.read(blob).
  drive(data, size, nullptr, /*ping=*/false, /*pickScene=*/false);

  switch (selector & 0x07) {
    case 0:
      drive(data, size, "JP2", false, false);
      break;
    case 1:
      drive(data, size, "J2K", false, false);
      break;
    case 2:
      drive(data, size, "JPT", false, false);
      break;
    case 3:
      drive(data, size, nullptr, /*ping=*/true, false);
      break;
    case 4:
      drive(data, size, "JP2", /*ping=*/true, false);
      break;
    case 5:
      drive(data, size, nullptr, false, /*pickScene=*/true);
      break;
    case 6:
      drive(data, size, "J2K", false, /*pickScene=*/true);
      break;
    default:
      drive(data, size, "JP2", false, /*pickScene=*/true);
      break;
  }

  return 0;
}

#include "travis.cc"