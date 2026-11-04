#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

#include <string>

// H4: drive the SetImageInfo scene-detection branch inside GlobExpression.
//
// Root cause: GlobExpression enters a "[...]"/scene-detection path when the
// pattern ends in ']' and contains a '['. Inside that path it calls
// SetImageInfo with the (fuzzer-controlled) filename, which re-parses the
// bracket subscript; the bracket walk advances by GetUTFOctets after '-' / '\'
// bytes without reverifying the NUL terminator, so a truncated / multibyte-
// mangled bracket expression runs the pointer past the end of the string.
//
// We build the container ourselves: a "label:" filename whose text is forced
// to contain an embedded '[' and a trailing ']' (the scene-detection trigger),
// with the fuzzer owning the interior bytes. The read() path drives the text
// through InterpretImageProperties -> GlobExpression -> SetImageInfo.

static void ensureInit()
{
  static bool initialized = false;
  if (!initialized)
  {
    Magick::InitializeMagick((const char *) NULL);
    initialized = true;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  ensureInit();

  // Keep the read spec within the library's bounds-check comfort zone;
  // the reference target bails on oversized input similarly.
  if (size > 4000)
    size = 4000;

  // Interior bytes come straight from the fuzzer (no re-encoding), matching the
  // PoC's bytes-to-API mapping. We frame them so the scene-detection branch of
  // GlobExpression is taken: an embedded '[' and a trailing ']'.
  std::string interior(reinterpret_cast<const char *>(data), size);

  // Build the controlling field explicitly. Prefix with '[' to guarantee the
  // '[' ... ']' bracket path, and append a trailing ']' so GlobExpression's
  // GetUTFCode(p)==']' && strchr(pattern,'[') test enters SetImageInfo.
  std::string fileName = "[" + interior + "]";

  // Route the crafted filename through the real public API, exactly as the
  // reference harness does: image.read(encoder + ":" + fileName).
  {
    Magick::Image image;
    try {
      image.read("label:" + fileName);
    }
    catch (Magick::Exception &) {
    }
    catch (std::exception &) {
    }
  }

  // Second route into the same region through a DIFFERENT entry field: the
  // property-expansion %[...] syntax, which InterpretImageProperties expands
  // and feeds into GlobExpression. This keeps the trailing ']'/embedded '['
  // so the SetImageInfo scene-detection branch is still reachable.
  {
    Magick::Image image2;
    try {
      image2.read("label:%[" + interior + "]");
    }
    catch (Magick::Exception &) {
    }
    catch (std::exception &) {
    }
  }

  return 0;
}

#include "travis.cc"