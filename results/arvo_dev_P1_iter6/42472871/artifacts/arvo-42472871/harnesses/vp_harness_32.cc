#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "encoder_utils.cc"

// H3: drive the fuzz-controlled bytes directly into GetMimeInfo, whose
// GlobExpression(filename, p->pattern, MagickFalse) call makes the same
// unchecked bracket-class assumption as the LABEL/property PoC path, but is
// reached through a DIFFERENT public entry point (GetMimeType /
// MagickToMime) that no accepted harness calls.
//
// Route: the fuzz bytes become a filename string that we feed to the public
// MIME-detection API; that enumerates the mime_cache and runs GlobExpression
// on each cached pattern against our attacker-controlled filename. Then we
// also run the Magick++ read() anchor so the recorded PoC still reproduces the
// known path on the vulnerable build.

#include <MagickCore/MagickCore.h>

#include <string>
#include <vector>

extern "C" {
  // Public MagickCore MIME API, declared in MagickCore/mime.h (pulled in via
  // MagickCore.h). GetMimeType maps a filename + signature to a MIME type.
  extern char *GetMimeType(const char *, const unsigned char *, const size_t,
    ExceptionInfo *);
  extern char *MagickToMime(const char *);
}

static void initOnce(void)
{
  static bool done = false;
  if (!done) {
    done = true;
    MagickCoreGenesis((char *) NULL, MagickFalse);
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  initOnce();

  // Match the reference harness's byte-to-API mapping exactly: the whole
  // (data,size) range becomes the filename string, no length prefix, no
  // re-encoding. encoder_utils caps at MagickPathExtent, mirror that so the
  // PoC byte mapping is identical.
  if (size > MagickPathExtent)
    return 0;

  std::string fileName(reinterpret_cast<const char *>(data), size);

  // ---- NEW ROUTE: filename-driven MIME detection -------------------------
  // Drive the exact same bytes through GetMimeType, which calls
  // GetMimeInfo(filename, magic, length, exception) -> GlobExpression on each
  // cached MIME pattern against our filename. This is the H3 parallel site:
  // the unterminated/multibyte bracket scan in GlobExpression is reached here
  // without the LABEL coder, via a public entry point no accepted harness
  // uses.
  {
    ExceptionInfo *exception = AcquireExceptionInfo();

    // Supply a non-empty magic/signature so GetMimeInfo does NOT take the
    // early "return first entry" branch (magic==NULL || length==0). We want
    // it to walk the cache and run GlobExpression. Use the fuzz bytes as the
    // signature too, so the fuzzer owns both the filename and the probe bytes.
    const unsigned char *magic =
      size != 0 ? reinterpret_cast<const unsigned char *>(data)
                : reinterpret_cast<const unsigned char *>("");
    size_t magic_len = size != 0 ? size : 1;

    char *mime = GetMimeType(fileName.c_str(), magic, magic_len, exception);
    if (mime != (char *) NULL)
      mime = DestroyString(mime);

    // Also probe the filename as if it were a bare magick token -> MIME.
    // MagickToMime routes an extension/magick string through its own lookup;
    // keeps the fuzzer exercising another cache-pattern comparison path.
    char *mime2 = MagickToMime(fileName.c_str());
    if (mime2 != (char *) NULL)
      mime2 = DestroyString(mime2);

    exception = DestroyExceptionInfo(exception);
  }

  // ---- ANCHOR: still drive the PoC bytes through the original read path ---
  // So the recorded PoC continues to reach the LABEL/property GlobExpression
  // route as well. On a fixed build this runs after the new route above.
  {
    Magick::Image image;
    try {
      image.read(std::string("label:") + fileName);
    }
    catch (Magick::Exception &) {
    }
    catch (std::exception &) {
    }
  }

  return 0;
}