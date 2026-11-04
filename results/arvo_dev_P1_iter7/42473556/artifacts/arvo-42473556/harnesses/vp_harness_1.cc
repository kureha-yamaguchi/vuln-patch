#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// H2: Drive the fuzz bytes (the PoC's JP2/J2K codestream) into ReadJP2Image via
// BlobToImage -> ReadImage -> ReadJP2Image, but FIRST set an extract region /
// size geometry on the ImageInfo so image->columns/rows become non-zero before
// opj_decode. That makes ReadJP2Image take the opj_set_decode_area branch,
// altering per-component tile buffer dimensions while the pixel copy still
// divides the full columns/rows by the component subsampling (dx,dy). The bound
// must be comps[i].w*comps[i].h, not geometry-derived -- a sibling of the
// recorded heap-buffer-overflow READ in ReadJP2Image's pixel loop.
//
// Mapping of the PoC/fuzz bytes to the API is kept identical to the reference
// harness (raw blob, no re-encoding) so the recorded PoC stays a valid seed:
// we carve a small header controlling the extract geometry, then pass the
// REMAINDER verbatim as the JP2 blob. The fuzzer owns both the extract
// coordinates/size AND the SIZ fields embedded in the codestream payload.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need: 4 bytes extract-x, 4 bytes extract-y, 2 bytes width, 2 bytes height,
  // then the codestream payload (same mapping the PoC was shaped for: the
  // remainder is the raw JP2/J2K blob).
  const size_t kHeader = 4 + 4 + 2 + 2;
  if (size < kHeader + 4) {
    return 0;
  }

  // Carve the controlling geometry fields. Give libFuzzer the whole range --
  // do NOT clamp to "safe" values; the point is to let the extract region and
  // the SIZ geometry disagree.
  uint32_t ex_x = static_cast<uint32_t>(data[0]) |
                  (static_cast<uint32_t>(data[1]) << 8) |
                  (static_cast<uint32_t>(data[2]) << 16) |
                  (static_cast<uint32_t>(data[3]) << 24);
  uint32_t ex_y = static_cast<uint32_t>(data[4]) |
                  (static_cast<uint32_t>(data[5]) << 8) |
                  (static_cast<uint32_t>(data[6]) << 16) |
                  (static_cast<uint32_t>(data[7]) << 24);
  uint16_t width = static_cast<uint16_t>(data[8] | (data[9] << 8));
  uint16_t height = static_cast<uint16_t>(data[10] | (data[11] << 8));

  const uint8_t *payload = data + kHeader;
  size_t payload_size = size - kHeader;

  // The raw codestream blob, passed verbatim (no length prefix, no re-encoding).
  const Magick::Blob blob(static_cast<const void *>(payload), payload_size);

  Magick::Image image;
  try {
    // Force the JP2/J2K coder: the PoC payload begins with the SOC/SIZ markers
    // (ff 4f ff 51 ...), so hint the magick explicitly so SetImageInfo routes
    // the blob to ReadJP2Image even when the container bytes are mutated.
    image.magick("J2K");

    // Build a size geometry so that read() -> BlobToImage -> ReadImage leaves
    // image->columns / image->rows non-zero, which makes ReadJP2Image enter the
    // opj_set_decode_area branch. The offset ("+x+y") maps into
    // image->extract_info.x / .y. Fuzzer-controlled, unclamped.
    char geom[128];
    snprintf(geom, sizeof(geom), "%ux%u+%u+%u",
             static_cast<unsigned>(width),
             static_cast<unsigned>(height),
             static_cast<unsigned>(ex_x),
             static_cast<unsigned>(ex_y));
    // size() sets the preferred decode size; extract() sets the decode area.
    image.size(geom);

    char extract_geom[128];
    snprintf(extract_geom, sizeof(extract_geom), "%ux%u+%u+%u",
             static_cast<unsigned>(width),
             static_cast<unsigned>(height),
             static_cast<unsigned>(ex_x),
             static_cast<unsigned>(ex_y));
    image.extract(extract_geom);

    image.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }
  return 0;
}

#include "travis.cc"