#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "encoder_utils.cc"

// MagickCore public entry points used to open a NEW route into GlobExpression
// that no accepted harness has driven: GetConfigureInfoList / GetConfigureList.
// These are declared in the MagickCore configure header, which is pulled in via
// the Magick++ umbrella header. We call GlobExpression indirectly through
// GetConfigureInfoList(pattern,...) with an attacker-controlled bracket pattern.
#include <MagickCore/MagickCore.h>

using namespace MagickCore;

static bool g_init = false;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (!g_init) {
    MagickCoreGenesis("encoder_label_fuzzer", MagickFalse);
    g_init = true;
  }

  if (size > MagickPathExtent)
    return 0;

  // Build a NUL-terminated pattern string from the raw fuzz bytes exactly as
  // the reference harness turns bytes into the API string (no prefix, no
  // re-encoding). The recorded PoC "%[#]%[*\xf7...\x5d" ends in ']' and
  // contains '[', so it enters the bracket-class scan of GlobExpression.
  char *pattern = (char *) malloc(size + 1);
  if (pattern == NULL)
    return 0;
  if (size != 0)
    memcpy(pattern, data, size);
  pattern[size] = '\0';

  ExceptionInfo *exception = AcquireExceptionInfo();

  // ROUTE 1 (NEW): GetConfigureInfoList -> GlobExpression(p->path, pattern,
  // MagickFalse) per cached config entry. This reaches the identical
  // unterminated-bracket scan via a public entry point not used by any
  // accepted harness.
  {
    size_t number_options = 0;
    const ConfigureInfo **configure_info =
      GetConfigureInfoList(pattern, &number_options, exception);
    if (configure_info != (const ConfigureInfo **) NULL)
      configure_info = (const ConfigureInfo **)
        RelinquishMagickMemory((void *) configure_info);
  }

  // ROUTE 2 (NEW): GetConfigureList -> GlobExpression over config names,
  // returning a NUL-terminated string array. Different caller, same scan.
  {
    size_t number_options = 0;
    char **configure_list =
      GetConfigureList(pattern, &number_options, exception);
    if (configure_list != (char **) NULL) {
      for (size_t i = 0; i < number_options; i++)
        if (configure_list[i] != (char *) NULL)
          configure_list[i] = DestroyString(configure_list[i]);
      configure_list = (char **) RelinquishMagickMemory((void *) configure_list);
    }
  }

  // ROUTE 3 (NEW): GetConfigureOptions -> pattern matching over config file
  // names. Another public list entry point exercising the same glob parse.
  {
    LinkedListInfo *options = GetConfigureOptions(pattern, exception);
    if (options != (LinkedListInfo *) NULL) {
      const StringInfo *option;
      ResetLinkedListIterator(options);
      while ((option = (const StringInfo *) GetNextValueInLinkedList(options)) !=
             (const StringInfo *) NULL)
        ;
      options = DestroyConfigureOptions(options);
    }
  }

  exception = DestroyExceptionInfo(exception);
  free(pattern);
  return 0;
}