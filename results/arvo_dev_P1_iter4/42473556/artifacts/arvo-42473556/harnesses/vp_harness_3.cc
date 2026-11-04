#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// H4: opj_set_decode_area route.
//
// ReadJP2Image calls opj_set_decode_area(...) when image->columns != 0 and
// image->rows != 0, using image->extract_info.x/y as the region origin and
// extract_info.{x,y}+columns/rows as the far corner. Those columns/rows and
// the extract origin are populated from the ImageInfo's "extract" geometry
// before the coder runs (via SetImageInfo / the size/extract options). The
// JP2 decoder trusts the SIZ-derived tile-component dimensions when it both
// allocates and reads the tile buffer; if the requested decode area is
// inconsistent with the trusted SIZ dimensions, the allocate-then-read sizing
// is driven by mismatched bounds — the same root cause as the recorded crash,
// reached through opj_set_decode_area rather than plain opj_decode.
//
// Route differs from the anchor harness: it drives the SAME J2K codestream
// bytes through Magick::Image's extract-geometry path (setSize / defineValue
// -> ImageInfo extract_info + columns/rows) before read(blob), so on a fixed
// build the fuzzer explores the region-extraction branch from here.
//
// Layout of (data, size):
//   [0..1]  extract width   (uint16 LE)  -> owned by fuzzer, not clamped
//   [2..3]  extract height  (uint16 LE)  -> owned by fuzzer, not clamped
//   [4..5]  extract x off   (uint16 LE)
//   [6..7]  extract y off   (uint16 LE)
//   [8..]   raw J2K codestream payload (spliced with a fixed SOC+SIZ scaffold
//           prefix so the fuzzer starts inside the J2K dialect)

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  const size_t kHeader = 8;
  if (size < kHeader + 4) {
    return 0;
  }

  const uint16_t extractW =
      static_cast<uint16_t>(data[0] | (static_cast<uint16_t>(data[1]) << 8));
  const uint16_t extractH =
      static_cast<uint16_t>(data[2] | (static_cast<uint16_t>(data[3]) << 8));
  const uint16_t extractX =
      static_cast<uint16_t>(data[4] | (static_cast<uint16_t>(data[5]) << 8));
  const uint16_t extractY =
      static_cast<uint16_t>(data[6] | (static_cast<uint16_t>(data[7]) << 8));

  const uint8_t *payload = data + kHeader;
  const size_t payload_len = size - kHeader;

  // Build a raw J2K container in-harness so IsJ2K(sans,4) is true
  // (OPJ_CODEC_J2K) and the fuzzer begins inside the right dialect. The
  // leading SOC (FF4F) + SIZ marker (FF51) make the reader take the J2K
  // branch; the SIZ body bytes are fuzzer-owned so the SIZ dimensions and
  // the extract rectangle both float freely.
  std::vector<uint8_t> buf;
  buf.reserve(payload_len + 2);

  // If the payload already begins with the SOC marker, trust it; otherwise
  // prepend SOC so the J2K branch is taken deterministically.
  if (!(payload_len >= 2 && payload[0] == 0xFF && payload[1] == 0x4F)) {
    buf.push_back(0xFF);
    buf.push_back(0x4F);
  }
  buf.insert(buf.end(), payload, payload + payload_len);

  const Magick::Blob blob(buf.data(), buf.size());

  Magick::Image image;
  try {
    // Request region extraction. Setting an extract geometry on the image's
    // ImageInfo causes columns/rows and extract_info.{x,y} to be populated,
    // which makes ReadJP2Image take the opj_set_decode_area branch.
    Magick::Geometry extract(extractW, extractH,
                             static_cast<ssize_t>(extractX),
                             static_cast<ssize_t>(extractY));
    // "extract" option drives image->extract_info and columns/rows for the
    // region-limited read.
    image.defineValue("jp2", "extract", extract);
    image.size(extract);

    // Also set the magick explicitly so the J2K coder is selected even when
    // auto-detection is uncertain for mutated inputs.
    image.magick("J2K");

    image.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }
  return 0;
}

#include "travis.cc"