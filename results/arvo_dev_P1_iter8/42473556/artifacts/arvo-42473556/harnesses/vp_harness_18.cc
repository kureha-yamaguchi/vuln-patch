#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include <Magick++/Geometry.h>

#include "utils.cc"

// H2: ReadJP2Image via Magick::Image::read(Blob) with an extract/crop region
// requested, so (image->columns && image->rows) != 0 and opj_set_decode_area()
// is invoked before opj_decode(). The subsequent sample copy still indexes the
// opj_image_t component buffers by image geometry -- the sibling site.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least the 4 geometry fields; keep the minimum small so the fuzzer
  // runs fast.
  const size_t kHdr = 8; // 4 x uint16 crop fields
  if (size < kHdr + 4) {
    return 0;
  }

  // Carve the controlling crop/extract fields from the leading bytes and give
  // libFuzzer the whole range -- do NOT clamp to "safe" values. These drive
  // image->columns/rows and image->extract_info.x/y, the inputs that the
  // opj_set_decode_area extract branch trusts to be consistent with the
  // decoded tile component geometry.
  uint16_t off_x =
      static_cast<uint16_t>(data[0] | (static_cast<uint16_t>(data[1]) << 8));
  uint16_t off_y =
      static_cast<uint16_t>(data[2] | (static_cast<uint16_t>(data[3]) << 8));
  uint16_t crop_w =
      static_cast<uint16_t>(data[4] | (static_cast<uint16_t>(data[5]) << 8));
  uint16_t crop_h =
      static_cast<uint16_t>(data[6] | (static_cast<uint16_t>(data[7]) << 8));

  // Remainder is the codestream payload. Build the variant's container in the
  // harness: emit the fixed J2K magic (0xFF 0x4F) so the library's IsJ2K()
  // detection takes the OPJ_CODEC_J2K branch, then splice the fuzz bytes into
  // the SIZ/COD/tile markers that the fuzzer owns.
  const uint8_t *payload = data + kHdr;
  size_t payload_len = size - kHdr;

  static const uint8_t j2k_magic[2] = {0xff, 0x4f};

  // If the fuzzed payload already begins with the J2K SOC marker, keep it as-is
  // so the recorded PoC (which starts ff 4f ...) stays a valid seed; otherwise
  // prepend the marker so we always land in the J2K dialect.
  bool has_magic = (payload_len >= 2 && payload[0] == 0xff && payload[1] == 0x4f);

  size_t blob_len = has_magic ? payload_len : (payload_len + sizeof(j2k_magic));
  uint8_t *blob_buf = static_cast<uint8_t *>(malloc(blob_len));
  if (blob_buf == nullptr) {
    return 0;
  }
  if (has_magic) {
    memcpy(blob_buf, payload, payload_len);
  } else {
    memcpy(blob_buf, j2k_magic, sizeof(j2k_magic));
    memcpy(blob_buf + sizeof(j2k_magic), payload, payload_len);
  }

  try {
    const Magick::Blob blob(blob_buf, blob_len);

    Magick::Image image;

    // Force the JP2/J2K reader explicitly so detection cannot drift to some
    // other coder as the fuzzer mutates the body.
    image.magick("J2K");

    // Request a sub-region extraction. In Magick++ this records the extract
    // geometry into the ImageInfo, which ReadImage/BlobToImage propagate into
    // image->columns, image->rows and image->extract_info -- making
    // ReadJP2Image take the (columns!=0 && rows!=0) branch that calls
    // opj_set_decode_area(). This is the route no accepted harness drives.
    Magick::Geometry region(crop_w, crop_h, off_x, off_y);
    image.extract(region);

    // Anchor: hand the crafted J2K codestream to the real public API the same
    // way the reference harness does (whole blob, no re-encoding).
    image.read(blob);

    // Explore further: drive the decoded state through additional calls so
    // that on the FIXED build (where the known crash is gone) the fuzzer keeps
    // exploring from here.
    image.crop(Magick::Geometry(crop_w ? crop_w : 1, crop_h ? crop_h : 1));
  } catch (Magick::Exception &) {
    free(blob_buf);
    return 0;
  } catch (...) {
    free(blob_buf);
    return 0;
  }

  free(blob_buf);
  return 0;
}

#include "travis.cc"