#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// Reach the JP2 decoder via the MagickWand/CLI "GetImageCache" style route:
// a path written to a temporary file is read back with ReadImage inside the
// wand/CLI machinery. We approximate H8 (GetImageCache) by driving the same
// fuzzed J2K codestream through the MagickWand C API (NewMagickWand +
// MagickReadImage over a file), which funnels through ReadImage -> ReadJP2Image
// exactly as GetImageCache does. This is a different public entry than the
// Magick++ Blob path that BlobToImage harnesses use.

#include <MagickWand/MagickWand.h>

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

using namespace MagickCore;

static bool g_init = false;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (!g_init) {
    MagickWandGenesis();
    g_init = true;
  }

  // Need at least the J2K SIZ marker header bytes to steer the dialect.
  if (size < 8)
    return 0;

  // Build a raw J2K codestream container so the fuzzer starts inside the
  // right dialect: emit the fixed SOC marker (ff 4f) and SIZ marker (ff 51)
  // then splice the fuzz bytes into the SIZ/tile fields that matter.
  // We carve a few controlling fields explicitly (image/tile grid, component
  // count) from the fuzz bytes and leave their full range to libFuzzer.
  //
  // Layout we emit:
  //   ff 4f                         SOC
  //   ff 51 <Lsiz:2> <Rsiz:2> <Xsiz:4> <Ysiz:4> <XOsiz:4> <YOsiz:4>
  //          <XTsiz:4> <YTsiz:4> <XTOsiz:4> <YTOsiz:4> <Csiz:2> ...
  // Rather than fully construct a valid SIZ (which would clamp the attacker
  // fields), we take the simpler and more faithful approach: prepend the SOC
  // marker and let the remaining fuzz bytes be the rest of the codestream.
  // This keeps the recorded PoC (which already begins ff 4f ff 51 ...) a valid
  // seed, while mutations freely vary the SIZ/COD/tile fields.

  // If the input already starts with the SOC marker, use it verbatim;
  // otherwise prepend it so we stay in the J2K branch.
  unsigned char *payload = NULL;
  size_t payload_len = 0;
  bool owns = false;

  if (size >= 2 && data[0] == 0xff && data[1] == 0x4f) {
    payload = (unsigned char *) data;
    payload_len = size;
  } else {
    payload_len = size + 2;
    payload = (unsigned char *) malloc(payload_len);
    if (payload == NULL)
      return 0;
    payload[0] = 0xff;
    payload[1] = 0x4f;
    memcpy(payload + 2, data, size);
    owns = true;
  }

  // Write payload to a temp file so the wand/CLI file-path route (the same
  // route GetImageCache takes: CopyMagickString(filename,path) + ReadImage)
  // is exercised, forcing the "J2K:" magick selection by extension.
  char tmpl[] = "/tmp/jp2fuzzXXXXXX";
  int fd = mkstemp(tmpl);
  if (fd < 0) {
    if (owns)
      free(payload);
    return 0;
  }

  size_t written = 0;
  while (written < payload_len) {
    ssize_t w = ::write(fd, payload + written, payload_len - written);
    if (w <= 0)
      break;
    written += (size_t) w;
  }
  ::close(fd);

  if (owns)
    free(payload);

  if (written != payload_len) {
    ::unlink(tmpl);
    return 0;
  }

  MagickWand *wand = NewMagickWand();
  if (wand != (MagickWand *) NULL) {
    // Force the J2K coder so the raw codestream dialect is selected
    // regardless of the temp file's extension.
    char filename[1024];
    snprintf(filename, sizeof(filename), "J2K:%s", tmpl);

    // Optionally exercise the reduce-factor / quality-layer scaling path that
    // feeds the unchecked tile-component allocation (cp_reduce / cp_layer).
    // Carve a reduce factor from the first byte so the fuzzer can drive it.
    char reduce[32];
    snprintf(reduce, sizeof(reduce), "%u", (unsigned) (data[0] & 0x07));
    MagickSetImageArtifact(wand, "jp2:reduce-factor", reduce);

    // The actual read: wand C API -> ReadImage -> ReadJP2Image.
    MagickReadImage(wand, filename);

    DestroyMagickWand(wand);
  }

  ::unlink(tmpl);
  return 0;
}

#include "travis.cc"