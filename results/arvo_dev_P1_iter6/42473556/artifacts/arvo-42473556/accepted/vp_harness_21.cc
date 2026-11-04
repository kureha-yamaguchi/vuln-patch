#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include <MagickCore/MagickCore.h>

#include "utils.cc"

// Base64 encoder (local helper, not a project API).
static std::string Base64Encode(const uint8_t *data, size_t size) {
  static const char tbl[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve(((size + 2) / 3) * 4);
  size_t i = 0;
  while (i + 3 <= size) {
    uint32_t n = (data[i] << 16) | (data[i + 1] << 8) | data[i + 2];
    out.push_back(tbl[(n >> 18) & 0x3F]);
    out.push_back(tbl[(n >> 12) & 0x3F]);
    out.push_back(tbl[(n >> 6) & 0x3F]);
    out.push_back(tbl[n & 0x3F]);
    i += 3;
  }
  if (i + 1 == size) {
    uint32_t n = data[i] << 16;
    out.push_back(tbl[(n >> 18) & 0x3F]);
    out.push_back(tbl[(n >> 12) & 0x3F]);
    out.push_back('=');
    out.push_back('=');
  } else if (i + 2 == size) {
    uint32_t n = (data[i] << 16) | (data[i + 1] << 8);
    out.push_back(tbl[(n >> 18) & 0x3F]);
    out.push_back(tbl[(n >> 12) & 0x3F]);
    out.push_back(tbl[(n >> 6) & 0x3F]);
    out.push_back('=');
  }
  return out;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  // Initialise the library once.
  static bool initialized = false;
  if (!initialized) {
    MagickCore::MagickCoreGenesis(NULL, MagickCore::MagickFalse);
    initialized = true;
  }

  // The raw J2K codestream bytes from the PoC form the payload.  We keep the
  // SOC/SIZ magic the fuzzer provides and leave the header fields (SIZ/COD/SOT
  // dimensions, precision, decomposition levels, tile-part length) fully under
  // fuzzer control -- these are the attacker-controlled fields that size the
  // tile-component data allocation in opj_alloc_tile_component_data.
  const uint8_t *payload = data;
  size_t payload_size = size;

  // Build an inline data URI that ReadInlineImage will decode (base64) and hand
  // to BlobToImage -> ReadImage -> ReadJP2Image.  We explicitly tag it as JP2
  // so SetImageInfo / GetMagickInfo route into the JP2 coder regardless of the
  // leading magic bytes (which the fuzzer may mutate away from ff 4f ff 51).
  std::string content = "data:image/jp2;base64,";
  content += Base64Encode(payload, payload_size);

  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
  MagickCore::ImageInfo *image_info = MagickCore::AcquireImageInfo();

  // Force the JP2 coder and drive the scene/tile-selection branch
  // (opj_get_decoded_tile) inside ReadJP2Image: number_scenes != 0 && scene != 0.
  (void) MagickCore::CopyMagickString(image_info->magick, "JP2",
                                      MagickPathExtent);
  (void) MagickCore::CopyMagickString(image_info->filename, "JP2:",
                                      MagickPathExtent);
  image_info->number_scenes = 1;
  // Derive the tile/scene index from the fuzz bytes (unclamped), so the
  // decoded-tile index feeding opj_get_decoded_tile / tcd allocation is
  // attacker-controlled rather than pinned to a safe value.
  image_info->scene =
      (size_t)(((unsigned)data[0] << 8) | (unsigned)data[1]);
  if (image_info->scene == 0)
    image_info->scene = 1;

  // Also exercise the reduce-factor / quality-layer scaling path, which the
  // root-cause note names as feeding the unchecked dimension computation.
  {
    char buf[32];
    (void) snprintf(buf, sizeof(buf), "%u", (unsigned)(data[2] & 0x07));
    (void) MagickCore::SetImageOption(image_info, "jp2:reduce-factor", buf);
    (void) snprintf(buf, sizeof(buf), "%u", (unsigned)(data[3] & 0x0F));
    (void) MagickCore::SetImageOption(image_info, "jp2:quality-layers", buf);
  }

  // New route into the region: ReadInlineImage (public MagickCore entry point)
  // base64-decodes the content and calls BlobToImage -> ReadImage -> ReadJP2Image.
  MagickCore::Image *image =
      MagickCore::ReadInlineImage(image_info, content.c_str(), exception);
  if (image != (MagickCore::Image *) NULL)
    image = MagickCore::DestroyImageList(image);

  image_info = MagickCore::DestroyImageInfo(image_info);
  exception = MagickCore::DestroyExceptionInfo(exception);
  return 0;
}

#include "travis.cc"