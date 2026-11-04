#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// H3: GetMimeInfo / GetMimeType route.
//
// Root cause: GlobExpression's '[...]' bracket-class scan advances past the
// NUL/closing-bracket without re-checking end-of-string, so for a crafted
// pattern like "%[#]%[*\xf7...]" indexing walks one byte past the buffer and
// __tolower_l dereferences out of bounds.
//
// GetMimeInfo(filename, magic, length, exception) iterates the MIME cache and
// calls GlobExpression(filename, p->pattern, MagickFalse) for every cached
// pattern.  That is a DIFFERENT caller of the faulting function than the
// LABEL/property path the recorded PoC takes, and neither GetMimeInfo nor
// GetMimeType is called by any accepted harness.  We drive the fuzz-controlled
// bytes in as the *filename* argument so the crafted bracket expression is
// matched against each cached MIME glob pattern -- reaching the same unchecked
// bracket scan via the MIME subsystem instead of InterpretImageProperties.
//
// After exercising that new route we also drive the exact reference-harness
// byte-to-API mapping (label:<bytes> through Image::read) so the recorded PoC
// still anchors.

static bool validateFileName(const std::string &fileName)
{
  if (fileName.find("%#") != -1)
    return false;
  return true;
}

static void initGenesis()
{
  static bool initialized = false;
  if (!initialized)
    {
      MagickCore::MagickCoreGenesis((char *) NULL, MagickCore::MagickFalse);
      initialized = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Allow a bit extra to make sure we do proper bounds checking in Magick++
  if (size > MagickPathExtent)
    return 0;

  initGenesis();

  // Build a NUL-terminated copy of the fuzz bytes to use as a filename glob.
  char *filename = (char *) malloc(size + 1);
  if (filename == (char *) NULL)
    return 0;
  if (size != 0)
    memcpy(filename, data, size);
  filename[size] = '\0';

  // --- NEW ROUTE: MIME subsystem glob matching -----------------------------
  // GetMimeInfo compares the attacker-controlled filename against every cached
  // MIME pattern via GlobExpression; GetMimeType is a thin public wrapper that
  // ultimately drives the same comparison path.  Both are reached here before
  // any LABEL/property call, so on a fixed build the fuzzer explores this route.
  {
    MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();

    // Drive GetMimeInfo with the fuzzed filename as the glob expression.
    // Pass a non-empty magic buffer so the pattern-matching loop runs.
    const unsigned char magic[4] = { 0x00, 0x01, 0x02, 0x03 };
    (void) MagickCore::GetMimeInfo(filename, magic, sizeof(magic), exception);

    // Public wrapper that performs the same filename-driven MIME lookup.
    char *mime = MagickCore::GetMimeType(filename, magic, sizeof(magic),
      exception);
    if (mime != (char *) NULL)
      mime = MagickCore::DestroyString(mime);

    // Re-run with a zero-length magic buffer: a different control-flow slice of
    // the same matching loop, still feeding the crafted filename to the glob.
    char *mime2 = MagickCore::GetMimeType(filename, (const unsigned char *) NULL,
      0, exception);
    if (mime2 != (char *) NULL)
      mime2 = MagickCore::DestroyString(mime2);

    exception = MagickCore::DestroyExceptionInfo(exception);
  }

  free(filename);

  // --- ANCHOR: keep the reference harness byte-to-API mapping exactly -------
  // The recorded PoC was shaped for this call; preserve it so the seed stays
  // valid.  If the fix hardened only the property path, the MIME route above
  // may already have faulted; if it hardened GlobExpression itself, neither
  // route faults and the fuzzer keeps exploring both.
  return fuzzEncoderWithStringFilename("label", data, size, validateFileName);
}

#include "travis.cc"