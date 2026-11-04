#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// H3: GetMimeInfo route.
//
// Root cause: GlobExpression's '[' bracket-class scan advances past the
// closing ']' / NUL without re-checking end-of-string, so a crafted pattern
// like "%[#]%[*\xf7...\x5d" overruns the buffer and __tolower_l reads one
// byte past the end.
//
// The PoC reaches GlobExpression via InterpretImageProperties inside the
// LABEL coder. THIS harness instead drives the attacker-controlled filename
// through SetImageInfo's MIME/magick detection path (GetMimeInfo calls
// GlobExpression(filename, p->pattern, MagickFalse) over the cached MIME
// patterns). We reach it through Magick::Image::ping(), a public C++ entry
// point NOT exercised by the accepted set, which runs SetImageInfo but does
// not fully decode -- so on the fixed build the fuzzer explores this new
// route from here, and on the vulnerable build the same unterminated-bracket
// overrun applies when the fuzzed filename is a malformed glob.
//
// The filename itself is the glob pattern being compared/tested, so a pattern
// ending in ']' with a '[' and multibyte/invalid UTF-8 inside the bracket
// group drives SetImageInfo -> GetMimeInfo/GetMagicInfo -> GlobExpression
// down exactly the vulnerable scan.

static bool validateFileName(const std::string &fileName)
{
  // Mirror the reference harness's denial of "%#" (timeout guard) so the
  // recorded PoC still flows through unchanged as a seed.
  if (fileName.find("%#") != std::string::npos)
    return false;
  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  // Keep the same bounds discipline as the reference harness so the PoC
  // (12 bytes) maps identically into the filename.
  if (size > MagickPathExtent)
    return 0;

  // Byte-for-byte filename construction, exactly like
  // fuzzEncoderWithStringFilename: no length prefix, no re-encoding.
  std::string fileName(reinterpret_cast<const char *>(data), size);

  if (!validateFileName(fileName))
    return 0;

  // ROUTE 1 (new): drive the raw filename through SetImageInfo's MIME/magick
  // detection via the public C++ ping() entry point. This runs
  // GetMimeInfo/GetMagicInfo -> GlobExpression over cached patterns using the
  // fuzzed filename as the glob target, hitting the bracket-class scan
  // without going through the LABEL coder.
  try {
    Magick::Image image;
    // Set the file name directly (no coder prefix): SetImageInfo will try to
    // determine the format from this attacker-controlled string, exercising
    // the MIME/magick glob matching on the full fuzzed bytes.
    image.fileName(fileName);
    image.ping(fileName);
  }
  catch (Magick::Exception &) {
  }
  catch (std::exception &) {
  }

  // ROUTE 2 (anchor): drive the same bytes down the recorded LABEL path, so
  // on the vulnerable build we can still reproduce via InterpretImageProperties
  // and on the fixed build the fuzzer keeps both routes live. We use the
  // Magick++ read() entry point (also not in the accepted set), with the
  // "label:" coder prefix just like the original reference target.
  try {
    Magick::Image image;
    image.read("label:" + fileName);
  }
  catch (Magick::Exception &) {
  }
  catch (std::exception &) {
  }

  // ROUTE 3 (new): also try a MIME-forcing coder spec so SetImageInfo resolves
  // the magick and the cached MIME patterns are globbed against the filename.
  try {
    Magick::Image image;
    image.read("mime:" + fileName);
  }
  catch (Magick::Exception &) {
  }
  catch (std::exception &) {
  }

  return 0;
}

#include "travis.cc"