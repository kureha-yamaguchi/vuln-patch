#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Pull in the MagickCore C API for the MIME route (H3).
#include <MagickCore/MagickCore.h>

static bool validateFileName(const std::string &fileName)
{
  // Mirror the reference harness so the recorded PoC remains a valid seed.
  if (fileName.find("%#") != std::string::npos)
    return false;
  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
  // Allow a bit extra to make sure we do proper bounds checking in Magick++.
  if (Size > MagickPathExtent)
    return 0;

  // Build a NUL-terminated filename from the fuzz bytes exactly as the
  // reference harness constructs the fileName string (no re-encoding, no
  // length prefix). This is the value that will be passed to GlobExpression
  // via GetMimeInfo's filename-pattern matching -- the H3 route.
  std::string fileName(reinterpret_cast<const char *>(Data), Size);

  // ---------------------------------------------------------------------
  // NEW ROUTE (H3): drive the fuzz-controlled filename into GlobExpression
  // through GetMimeInfo, a public MagickCore entry point that no accepted
  // harness calls. GetMimeInfo iterates the MIME cache calling
  // GlobExpression(filename, p->pattern, MagickFalse) for every pattern.
  // This reaches the same unterminated-bracket scan from a completely
  // different caller than the LABEL/InterpretImageProperties path.
  // ---------------------------------------------------------------------
  {
    MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();

    // Carve a small "magic" signature prefix from the head of the fuzz bytes
    // so the magic-based branch of GetMimeInfo is also exercised, while the
    // filename (full fuzz string) drives the GlobExpression pattern match.
    const unsigned char *magic = (Size > 0) ?
      reinterpret_cast<const unsigned char *>(Data) : (const unsigned char *) NULL;
    size_t magic_length = Size;

    // Pass 1: magic + length set -> both the signature and the glob-pattern
    // comparisons run against the fuzz-controlled filename.
    (void) MagickCore::GetMimeInfo(fileName.c_str(), magic, magic_length,
      exception);

    // Pass 2: no magic (length 0) forces GetMimeInfo to short-circuit before
    // the pattern loop; kept to vary the call shape and exercise the early
    // return path with the same filename.
    (void) MagickCore::GetMimeInfo(fileName.c_str(),
      (const unsigned char *) NULL, 0, exception);

    exception = MagickCore::DestroyExceptionInfo(exception);
  }

  // ---------------------------------------------------------------------
  // ANCHOR: keep the reference harness's byte-to-API mapping so the recorded
  // PoC stays a valid seed and the fixed build gets exercised through the
  // full read() path after the new route above has run.
  // ---------------------------------------------------------------------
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

#include "travis.cc"