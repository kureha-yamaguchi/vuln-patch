#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "MagickCore/MagickCore.h"

#include "utils.cc"
#include "encoder_utils.cc"

using namespace MagickCore;

static bool validateFileName(const std::string &fileName)
{
  if (fileName.find("%#") != std::string::npos)
    return false;
  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size == 0)
    return 0;

  // Keep the reference harness byte-to-API mapping intact so the recorded PoC
  // remains a valid seed: fuzzEncoderWithStringFilename builds a NUL-free
  // std::string from exactly (data,size).
  if (size > MagickPathExtent)
    return 0;

  // Build the same NUL-terminated pattern buffer the PoC bytes describe.
  char *pattern = (char *) malloc(size + 1);
  if (pattern == (char *) NULL)
    return 0;
  memcpy(pattern, data, size);
  pattern[size] = '\0';

  ExceptionInfo *exception = AcquireExceptionInfo();

  /*
    NEW ROUTE: drive the fuzzed bytes as a glob pattern into
    GetConfigureInfoList(), a public entry point that reaches GlobExpression()
    and therefore __tolower_l along a call path no accepted harness walks
    (GetConfigureList/GetCoderInfoList/GetColorInfoList are already covered;
    GetConfigureInfoList returning const ConfigureInfo ** is not).
  */
  {
    size_t number_options = 0;
    const ConfigureInfo **config_list =
      GetConfigureInfoList(pattern, &number_options, exception);
    if (config_list != (const ConfigureInfo **) NULL)
      config_list = (const ConfigureInfo **)
        RelinquishMagickMemory((void *) config_list);
  }

  exception = DestroyExceptionInfo(exception);
  free(pattern);

  /*
    ANCHOR: still drive the exact PoC bytes through the original
    ReadLABELImage -> InterpretImageProperties -> GlobExpression path via the
    Magick++ public API, so the recorded seed reproduces the known behaviour
    and, on a fixed build, execution flows past it into the new route above on
    subsequent iterations.
  */
  fuzzEncoderWithStringFilename("label", data, size, validateFileName);

  return 0;
}

#include "travis.cc"