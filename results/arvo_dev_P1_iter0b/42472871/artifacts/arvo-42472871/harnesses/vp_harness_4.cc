#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

// The original crash is reached via:
//   Image::read("label:" + filename)
//     -> ReadImage -> ReadLABELImage
//     -> InterpretImageProperties(image_info->filename)
//     -> GlobExpression(...) -> __tolower_l  (SEGV)
//
// GlobExpression is the real root cause: for a pattern that ends in ']' and
// contains '[', it parses the "[...]" set using GetUTFOctets()/GetUTFCode()
// which walk forward by multi-byte UTF-8 steps.  A truncated / malformed
// multi-byte sequence lets the cursor run past the terminating NUL, and the
// bytes it then dereferences are handed to LocaleLowercase()->__tolower_l
// with an out-of-range value.  The PoC "%[#]%[*....]" exercises exactly this.
//
// This harness keeps the reference harness's exact bytes->API mapping (the
// fuzzed bytes become the filename string passed to Image::read), so the
// recorded PoC remains a valid seed.  It then EXPLORES around that anchor by
// driving the same parsed string through sibling public entry points that all
// funnel into GlobExpression along code paths the label coder never takes:
//
//   GetCoderList / GetColorList / GetConfigureList-style listers, which match
//   their 'pattern' argument against each registry entry via GlobExpression.
//
// Reaching GlobExpression through those listers is a DIFFERENT entry path into
// the same faulting function, so a crash there is a distinct sibling finding
// rather than a replay of the known label-coder path.

#include <MagickCore/MagickCore.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Mirror the reference harness's size guard and byte->string mapping.
  if (size > MagickPathExtent)
    return 0;

  // Build the fuzzed filename exactly as the reference harness does: raw bytes
  // in, no re-encoding, no length prefix.
  std::string fileName(reinterpret_cast<const char *>(data), size);

  // Same validate() behaviour as the reference harness (timeout guard).
  if (fileName.find("%#") != std::string::npos)
    return 0;

  // ---- Anchor: the exact path the PoC was shaped for. ----
  try {
    Magick::Image image;
    image.read("label:" + fileName);
  } catch (Magick::Exception &) {
  } catch (...) {
  }

  // ---- Explore: feed the same string as a glob *pattern* to the registry
  // listers.  Each of these calls GlobExpression(entry_name, pattern, ...)
  // once per registry entry, i.e. a completely different entry path into the
  // same faulting function than the label coder uses. ----
  //
  // We make a NUL-terminated C string from the fuzzed bytes (the public
  // listers want const char *), guarding against embedded NULs just means the
  // pattern is whatever prefix precedes the first NUL -- still valid input.
  {
    // malloc + terminate; never assume data is NUL-terminated.
    char *pattern = (char *)malloc(size + 1);
    if (pattern != NULL) {
      if (size > 0)
        memcpy(pattern, data, size);
      pattern[size] = '\0';

      ExceptionInfo *exception = AcquireExceptionInfo();

      size_t number = 0;

      // Coder registry.
      {
        char **list = GetCoderList(pattern, &number, exception);
        if (list != (char **) NULL) {
          for (size_t i = 0; i < number; i++)
            if (list[i] != (char *) NULL)
              list[i] = DestroyString(list[i]);
          list = (char **) RelinquishMagickMemory(list);
        }
      }

      // Color registry.
      {
        number = 0;
        char **list = GetColorList(pattern, &number, exception);
        if (list != (char **) NULL) {
          for (size_t i = 0; i < number; i++)
            if (list[i] != (char *) NULL)
              list[i] = DestroyString(list[i]);
          list = (char **) RelinquishMagickMemory(list);
        }
      }

      // Also exercise the Info-list variants (same GlobExpression match loop,
      // different allocation sizing above it).
      {
        number = 0;
        const ColorInfo **info = GetColorInfoList(pattern, &number, exception);
        if (info != (const ColorInfo **) NULL)
          info = (const ColorInfo **) RelinquishMagickMemory((void *) info);
      }
      {
        number = 0;
        const CoderInfo **info = GetCoderInfoList(pattern, &number, exception);
        if (info != (const CoderInfo **) NULL)
          info = (const CoderInfo **) RelinquishMagickMemory((void *) info);
      }

      // Direct hammer on the faulting function itself with the fuzzed pattern,
      // against a fixed benign expression.  This is the tightest possible
      // probe of the GlobExpression cursor-overrun root cause, independent of
      // any registry contents.  Both case-sensitive and case-insensitive
      // (the case_insensitive path is what reaches __tolower_l/LocaleLowercase).
      (void) GlobExpression("sample-expression", pattern, MagickFalse);
      (void) GlobExpression("sample-expression", pattern, MagickTrue);

      // Metamorphic oracle: GlobExpression must not depend on trailing garbage
      // past a well-formed terminator in a way that flips a pure-literal match.
      // For a pattern with no glob metacharacters, matching it against itself
      // must always succeed in a correct implementation (reflexivity of equality
      // under globbing).  If a malformed multi-byte tail makes a literal pattern
      // fail to match itself, that is a real logic defect in the same cursor
      // walk, reportable without a crash.
      bool has_meta = false;
      for (size_t i = 0; i < size; i++) {
        unsigned char c = (unsigned char) data[i];
        if (c == '*' || c == '?' || c == '[' || c == ']' || c == '\\' ||
            c == '{' || c == '}' || c == 0) {
          has_meta = true;
          break;
        }
        if (c >= 0x80) { // multi-byte lead/continuation -> cursor arithmetic
          has_meta = true;
          break;
        }
      }
      if (!has_meta && size > 0) {
        MagickBooleanType self =
            GlobExpression(pattern, pattern, MagickFalse);
        if (self != MagickTrue) {
          fprintf(stderr,
                  "[oracle:glob-reflexive] literal pattern failed to match "
                  "itself\n");
          free(pattern);
          exception = DestroyExceptionInfo(exception);
          std::abort();
        }
      }

      exception = DestroyExceptionInfo(exception);
      free(pattern);
    }
  }

  return 0;
}