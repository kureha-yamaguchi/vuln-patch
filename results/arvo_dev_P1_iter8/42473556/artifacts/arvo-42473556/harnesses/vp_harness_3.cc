#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

#include <string>
#include <vector>

// Base64 encoder (local, not a project API) used only to build the
// "inline:" container around the fuzzed J2K codestream so that the
// Magick++ read(string) path dispatches through ReadInlineImage ->
// BlobToImage -> ReadImage -> ReadJP2Image, a route distinct from the
// reference harness's Image::read(Blob) path.
static std::string Base64Encode(const uint8_t *data, size_t size) {
  static const char tbl[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve(((size + 2) / 3) * 4);
  size_t i = 0;
  for (; i + 3 <= size; i += 3) {
    uint32_t v = (uint32_t(data[i]) << 16) | (uint32_t(data[i + 1]) << 8) |
                 uint32_t(data[i + 2]);
    out.push_back(tbl[(v >> 18) & 0x3F]);
    out.push_back(tbl[(v >> 12) & 0x3F]);
    out.push_back(tbl[(v >> 6) & 0x3F]);
    out.push_back(tbl[v & 0x3F]);
  }
  size_t rem = size - i;
  if (rem == 1) {
    uint32_t v = uint32_t(data[i]) << 16;
    out.push_back(tbl[(v >> 18) & 0x3F]);
    out.push_back(tbl[(v >> 12) & 0x3F]);
    out.push_back('=');
    out.push_back('=');
  } else if (rem == 2) {
    uint32_t v = (uint32_t(data[i]) << 16) | (uint32_t(data[i + 1]) << 8);
    out.push_back(tbl[(v >> 18) & 0x3F]);
    out.push_back(tbl[(v >> 12) & 0x3F]);
    out.push_back(tbl[(v >> 6) & 0x3F]);
    out.push_back('=');
  }
  return out;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Minimum so there is at least a nub of a codestream to splice.
  if (size < 4)
    return 0;

  // NEW ROUTE (distinct from the reference harness which uses Image::read(Blob)
  // straight into BlobToImage): build the data-URI "inline:" dialect container
  // around the fuzzed bytes and read it by filename.  The Magick++
  // Image::read(string) entry will interpret the "inline:" prefix and dispatch
  // to ReadInlineImage, which base64-decodes and hands the payload to
  // BlobToImage -> ReadImage -> the JP2 reader.  The fuzzer mutates the raw
  // J2K codestream in the payload portion; we only wrap it, never re-encode
  // the semantics of the bytes themselves.
  //
  // We force the JP2 media type so SetImageInfo/ReadImage selects the JPEG2000
  // codestream reader for the decoded payload, aiming ReadJP2Image's unchecked
  // tile/component copy loop along a caller the fix may not have hardened.
  std::string encoded = Base64Encode(data, size);
  std::string inline_uri;
  inline_uri.reserve(encoded.size() + 48);
  inline_uri += "inline:data:image/jp2;base64,";
  inline_uri += encoded;

  try {
    Magick::Image image;
    image.read(inline_uri);
  } catch (Magick::Exception &) {
    return 0;
  } catch (...) {
    return 0;
  }

  // Second, distinct variant on the same parsed state: feed the *same* bytes
  // directly as a Blob but with the J2K magick explicitly set, so the blob
  // path through BlobToImage sees a J2K-typed blob regardless of magic
  // detection.  This exercises BlobToImage's GetMagickInfo/SetImageInfo
  // branch for an explicitly-typed buffer (the H4 assumption: BlobToImage
  // trusts the detected/declared format's reader to bound the data).
  try {
    Magick::Blob blob(data, size);
    Magick::Image image2;
    image2.magick("J2K");
    image2.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (...) {
    return 0;
  }

  return 0;
}

#include "travis.cc"