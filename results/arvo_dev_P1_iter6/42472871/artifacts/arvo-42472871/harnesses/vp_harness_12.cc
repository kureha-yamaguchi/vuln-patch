#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

// MagickCore public API for the new route (GetConfigureInfoList -> GlobExpression)
#include <MagickCore/MagickCore.h>

// Initialise the library once, the same way the project's fuzz entry does.
static bool init_magick()
{
  // Magick::InitializeMagick / MagickCoreGenesis is driven by the project's
  // own fuzz scaffolding, but we also ensure core is up for the direct
  // MagickCore calls below. MagickCoreGenesis is idempotent-safe to call once.
  static bool once = []() {
    MagickCoreGenesis((char *) NULL, MagickFalse);
    return true;
  }();
  return once;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  init_magick();

  // Keep the reference harness's bytes-to-API mapping: the whole input is the
  // filename payload. Respect the same bounds-check so the PoC remains a valid
  // seed (fuzzEncoderWithStringFilename bails for Size > MagickPathExtent).
  if (size > MagickPathExtent)
    return 0;

  // Build a NUL-terminated copy of the fuzz bytes. This is the "pattern" that
  // will be driven into GlobExpression along several routes. The fuzzer owns
  // every byte; nothing is clamped to a safe value.
  char *pattern = (char *) malloc(size + 1);
  if (pattern == (char *) NULL)
    return 0;
  memcpy(pattern, data, size);
  pattern[size] = '\0';

  // ---------------------------------------------------------------------------
  // NEW ROUTE: GetConfigureInfoList(pattern, ...) -> GlobExpression(p->path,
  // pattern, MagickFalse).  This is a sibling GlobExpression caller that no
  // accepted harness exercises. It feeds the same unterminated/overrunning
  // bracket pattern into the exact unchecked bracket-class scan named in the
  // crash, but from the configure-lookup call path rather than the LABEL path.
  // Driving the fuzz bytes through here BEFORE the anchored read means that on
  // a fixed build the whole harness runs and the fuzzer explores this route.
  // ---------------------------------------------------------------------------
  {
    ExceptionInfo *exception = AcquireExceptionInfo();
    size_t number_options = 0;
    const ConfigureInfo **configure_info =
      GetConfigureInfoList(pattern, &number_options, exception);
    if (configure_info != (const ConfigureInfo **) NULL)
      configure_info = (const ConfigureInfo **)
        RelinquishMagickMemory((void *) configure_info);
    exception = DestroyExceptionInfo(exception);
  }

  // ---------------------------------------------------------------------------
  // Second new sibling GlobExpression caller: GetColorList / GetColorInfoList
  // variants are already covered, but GetConfigureInfoList above is the primary
  // new route. As a further direct probe of the same unchecked scan, also run
  // the pattern through GetConfigureInfoList-adjacent list lookup that is NOT
  // in the already-called set is sufficient; avoid re-calling covered ones.
  // ---------------------------------------------------------------------------

  // ---------------------------------------------------------------------------
  // ANCHOR: reproduce the recorded PoC path exactly as the reference harness
  // does -- Image::read("label:" + fileName) -> ReadLABELImage ->
  // InterpretImageProperties -> GlobExpression.  Same bytes, same mapping, so
  // the seeded PoC still drives the known site. On the fixed build this just
  // reads a (benign) label and returns, after the new route above has run.
  // ---------------------------------------------------------------------------
  {
    std::string fileName(reinterpret_cast<const char *>(data), size);
    Magick::Image image;
    try {
      image.read("label:" + fileName);
    }
    catch (Magick::Exception &) {
    }
    catch (std::exception &) {
    }
  }

  free(pattern);
  return 0;
}