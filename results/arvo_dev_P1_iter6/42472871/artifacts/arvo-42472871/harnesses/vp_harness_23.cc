#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Reach GlobExpression via the configure/color list lookup entry points.
// These public APIs call GlobExpression(entry->name, pattern, MagickFalse)
// for every cached entry, driving the attacker-controlled pattern straight
// into the unchecked bracket-class scan (the same root cause as the LABEL
// coder path) but through GetConfigureInfoList / GetColorList / GetCoderList
// which no accepted harness exercises.

using MagickCore::ExceptionInfo;
using MagickCore::ConfigureInfo;
using MagickCore::CoderInfo;
using MagickCore::AcquireExceptionInfo;
using MagickCore::DestroyExceptionInfo;
using MagickCore::GetConfigureInfoList;
using MagickCore::GetColorList;
using MagickCore::GetCoderList;
using MagickCore::RelinquishMagickMemory;

static void ensureInit()
{
  static bool initialized = false;
  if (!initialized) {
    MagickCore::MagickCoreGenesis((char *) NULL, MagickCore::MagickFalse);
    initialized = true;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  ensureInit();

  if (size > MagickPathExtent)
    return 0;

  // Keep the reference harness byte-to-API mapping: the PoC bytes ARE the
  // glob pattern. The reference harness builds "label:" + fileName and the
  // bytes end up in image_info->filename which GlobExpression scans. Here we
  // feed the identical bytes directly as the pattern argument, NUL-terminated,
  // so the same "%[#]%[*\xf7...\x5d" bracket group hits the same unchecked
  // scan via a different public entry point.
  char *pattern = (char *) malloc(size + 1);
  if (pattern == NULL)
    return 0;
  if (size > 0)
    memcpy(pattern, data, size);
  pattern[size] = '\0';

  ExceptionInfo *exception = AcquireExceptionInfo();

  // Route 1: configure info list lookup -> GlobExpression(name, pattern, ...)
  {
    size_t number_options = 0;
    const ConfigureInfo **configure_info =
      GetConfigureInfoList(pattern, &number_options, exception);
    if (configure_info != (const ConfigureInfo **) NULL)
      configure_info = (const ConfigureInfo **)
        RelinquishMagickMemory((void *) configure_info);
  }

  // Route 2: color name list lookup -> GlobExpression(name, pattern, ...)
  {
    size_t number_colors = 0;
    char **color_list = GetColorList(pattern, &number_colors, exception);
    if (color_list != (char **) NULL) {
      for (size_t i = 0; i < number_colors; i++)
        color_list[i] = (char *) RelinquishMagickMemory(color_list[i]);
      color_list = (char **) RelinquishMagickMemory((void *) color_list);
    }
  }

  // Route 3: coder name list lookup -> GlobExpression(name, pattern, ...)
  {
    size_t number_coders = 0;
    char **coder_list = GetCoderList(pattern, &number_coders, exception);
    if (coder_list != (char **) NULL) {
      for (size_t i = 0; i < number_coders; i++)
        coder_list[i] = (char *) RelinquishMagickMemory(coder_list[i]);
      coder_list = (char **) RelinquishMagickMemory((void *) coder_list);
    }
  }

  exception = DestroyExceptionInfo(exception);
  free(pattern);
  return 0;
}