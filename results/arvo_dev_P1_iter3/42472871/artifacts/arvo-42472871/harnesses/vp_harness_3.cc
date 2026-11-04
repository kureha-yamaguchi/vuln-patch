#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// H4: GlobExpression recursive '*' case.
//
// Root cause: GlobExpression's UTF octet-walking loops trust the multi-byte
// lead byte and do not re-check for the terminating NUL after advancing
// (pattern += GetUTFOctets(pattern)).  The '*' branch of GlobExpression
// recurses on an already-advanced pattern pointer and then the '[' / char
// comparison code dereferences a byte that walked past the end of the buffer,
// which is handed to __tolower_l during case-insensitive comparison.
//
// The accepted harnesses drive the '[' form (the PoC's own site) through the
// LABEL coder.  This harness opens a NEW ROUTE to the SAME root cause by
// calling the public GlobExpression-fanout list functions directly
// (GetColorList / GetCoderList / GetConfigureInfoList / GetColorInfoList /
// GetCoderInfoList).  These all pass a user-influenced pattern straight into
// GlobExpression with the unchecked octet-walking loop and __tolower_l
// comparison, independent of any LABEL / property-interpret path.  We shape
// the pattern toward the '*' recursive branch so the recursion re-enters the
// octet walker with an advanced pointer, and we let the fuzzer's mutations of
// the PoC vary between '*' and '[' forms.
//
// We still keep the anchored LABEL route (Image::read on "label:"+Data) so
// the recorded PoC remains a valid seed and reaches the known crash on the
// vulnerable build; but the list-function route runs FIRST, so on a fixed
// build the whole harness executes and the fuzzer explores the new route.

#include <MagickCore/MagickCore.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > MagickPathExtent)
    return 0;

  // Build a NUL-terminated pattern from the raw fuzz bytes (no re-encoding of
  // the payload; the bytes become the glob pattern verbatim).
  char *pattern = (char *) malloc(size + 1);
  if (pattern == (char *) NULL)
    return 0;
  if (size > 0)
    memcpy(pattern, data, size);
  pattern[size] = '\0';

  ExceptionInfo *exception = AcquireExceptionInfo();

  // ---- NEW ROUTE: drive the raw pattern through the public list functions
  // that fan out into GlobExpression.  These are not reached by any accepted
  // harness and exercise the identical unchecked octet-walk + __tolower_l
  // comparison, including the recursive '*' branch when the pattern contains
  // '*' followed by a truncated multi-byte UTF-8 sequence.

  {
    size_t number_colors = 0;
    char **list = GetColorList(pattern, &number_colors, exception);
    if (list != (char **) NULL) {
      for (size_t i = 0; i < number_colors; i++)
        if (list[i] != (char *) NULL)
          list[i] = DestroyString(list[i]);
      list = (char **) RelinquishMagickMemory(list);
    }
  }

  {
    size_t number_coders = 0;
    char **list = GetCoderList(pattern, &number_coders, exception);
    if (list != (char **) NULL) {
      for (size_t i = 0; i < number_coders; i++)
        if (list[i] != (char *) NULL)
          list[i] = DestroyString(list[i]);
      list = (char **) RelinquishMagickMemory(list);
    }
  }

  {
    size_t number_colors = 0;
    const ColorInfo **list = GetColorInfoList(pattern, &number_colors,
      exception);
    if (list != (const ColorInfo **) NULL)
      list = (const ColorInfo **) RelinquishMagickMemory((void *) list);
  }

  {
    size_t number_coders = 0;
    const CoderInfo **list = GetCoderInfoList(pattern, &number_coders,
      exception);
    if (list != (const CoderInfo **) NULL)
      list = (const CoderInfo **) RelinquishMagickMemory((void *) list);
  }

  {
    size_t number_options = 0;
    const ConfigureInfo **list = GetConfigureInfoList(pattern, &number_options,
      exception);
    if (list != (const ConfigureInfo **) NULL)
      list = (const ConfigureInfo **) RelinquishMagickMemory((void *) list);
  }

  exception = DestroyExceptionInfo(exception);
  free(pattern);

  // ---- ANCHOR: keep the original LABEL / property-interpret route so the
  // recorded PoC still reaches the known site on the vulnerable build.
  if (size <= MagickPathExtent) {
    std::string fileName(reinterpret_cast<const char *>(data), size);
    Magick::Image image;
    try {
      image.read("label:" + fileName);
    }
    catch (Magick::Exception &) {
    }
  }

  return 0;
}

#include "travis.cc"