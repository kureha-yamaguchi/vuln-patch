#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Bring in the C API for the MIME / glob route.
#include <MagickCore/MagickCore.h>

static void ensureGenesis()
{
  static bool initialized = false;
  if (!initialized) {
    MagickCore::MagickCoreGenesis((char *) NULL, MagickCore::MagickFalse);
    initialized = true;
  }
}

/*
  H3: GetMimeInfo route.

  GetMimeInfo(filename, magic, length, exception) iterates the MIME cache and
  calls GlobExpression(filename, p->pattern, MagickFalse) for each cached
  pattern. The fuzz bytes become the filename, so a malformed bracket-class in
  a cached pattern vs. an attacker-controlled filename exercises the same
  unterminated-bracket scan in GlobExpression that the LABEL coder reaches via
  InterpretImageProperties -- but through a completely different public API and
  caller chain (GetMimeType / GetMimeInfo instead of Image::read / ReadLABEL).

  We feed the raw PoC bytes as the filename exactly as the reference harness
  constructs the std::string from (Data, Size): no prefix, no re-encoding.
*/
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  ensureGenesis();

  // Keep the reference harness's bounds guard so the PoC maps identically.
  if (size > MagickPathExtent)
    return 0;

  // NUL-terminated copy of the fuzz bytes to use as the filename.
  char *filename = (char *) malloc(size + 1);
  if (filename == (char *) NULL)
    return 0;
  if (size != 0)
    memcpy(filename, data, size);
  filename[size] = '\0';

  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();

  // Route A: filename-only MIME detection -> GetMimeInfo with magic==NULL
  // returns early without GlobExpression on the pattern, so to actually reach
  // the glob-matching loop we must pass a non-NULL magic with non-zero length.
  // Build a small magic buffer from the fuzz tail so the loop executes the
  // priority/pattern comparison path, driving GlobExpression(filename, pattern).
  {
    // Carve a magic signature: first few bytes of input, padded if short.
    unsigned char magic[16];
    size_t mlen = size < sizeof(magic) ? size : sizeof(magic);
    if (mlen == 0) {
      magic[0] = 0x00;
      mlen = 1;
    } else {
      memcpy(magic, data, mlen);
    }

    // GetMimeInfo(const char *filename, const unsigned char *magic,
    //             const size_t length, ExceptionInfo *exception)
    const MagickCore::MimeInfo *info =
      MagickCore::GetMimeInfo(filename, magic, mlen, exception);
    (void) info;
  }

  // Route B: also exercise the filename-driven pattern loop directly via
  // GetMimeType(const char *filename, const unsigned char *magic,
  //             const size_t length, ExceptionInfo *exception).
  // This is a distinct public entry point from anything the accepted set calls.
  {
    unsigned char magic2[8];
    size_t m2 = size < sizeof(magic2) ? size : sizeof(magic2);
    if (m2 == 0) {
      magic2[0] = 0xFF;
      m2 = 1;
    } else {
      memcpy(magic2, data, m2);
    }

    const char *mime = MagickCore::GetMimeType(filename, magic2, m2, exception);
    (void) mime;
  }

  exception = MagickCore::DestroyExceptionInfo(exception);
  free(filename);
  return 0;
}

#include "travis.cc"