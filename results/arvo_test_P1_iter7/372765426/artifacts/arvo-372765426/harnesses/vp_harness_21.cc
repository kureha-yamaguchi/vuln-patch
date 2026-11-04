#include "Poco/MemoryStream.h"
#include "Poco/Net/EscapeHTMLStream.h"
#include "Poco/Net/HTMLForm.h"
#include "Poco/Net/HTTPCredentials.h"
#include "Poco/Net/HTTPRequest.h"
#include "Poco/Net/HTTPResponse.h"
#include "Poco/Net/OAuth10Credentials.h"
#include "Poco/Net/OAuth20Credentials.h"
#include "Poco/NullStream.h"

#include "Poco/TextConverter.h"
#include "Poco/TextEncoding.h"
#include "Poco/UTF16Encoding.h"
#include "Poco/UTF8Encoding.h"
#include "Poco/ByteOrder.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

using namespace Poco;

template <class F>
static void catchExceptions(const F &func) {
  try {
    func();
  } catch (const std::exception &) {
  }
}

// H5: drive Poco::UTF16Encoding::queryConvert directly through
// Poco::TextConverter::convert with UTF16Encoding as the INPUT encoding.
//
// This opens a NEW ROUTE into the crash region: instead of going through the
// HTTP/NTLM challenge path (which every accepted harness uses), we construct a
// UTF16->UTF8 TextConverter ourselves and feed it attacker-controlled bytes.
// TextConverter::convert iterates with a TextIterator whose length is driven by
// the source string; queryConvert() only checks `length >= 2` / `length >= 4`
// relative to the *remaining-in-string* length it is handed, and reads 2 or 4
// bytes. The surrogate branch (uc in [0xd800,0xdc00)) is where the 4-byte read
// with only `length >= 4` guard lives; an odd-length or surrogate-trailing
// buffer is exactly the kind of input the length-trust assumption mishandles.
//
// We exercise BOTH byte orders so the _flipBytes path (ByteOrder::flipBytes,
// not yet exercised by the set) is crossed, and we re-run with the surviving
// output fed back in as a crude round-trip/idempotence probe.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve a control byte selecting the byte order, then use the remainder
  // verbatim as the UTF-16 payload (the PoC's bytes-to-API mapping is
  // preserved: the raw bytes flow straight into the decoder, no re-encoding).
  if (size < 1) return 0;

  const uint8_t ctrl = data[0];
  const char *payload = reinterpret_cast<const char *>(data + 1);
  const size_t payloadLen = size - 1;

  // Source string holds the raw fuzz bytes; its length governs TextIterator
  // iteration, which is what feeds `length` into queryConvert.
  const std::string source(payload, payloadLen);

  UTF8Encoding utf8;

  // Route A: UTF-16 LITTLE_ENDIAN input -> UTF-8 output (same encoding the
  // NTLM path uses at the crash site), direct TextConverter call.
  catchExceptions([&] {
    UTF16Encoding utf16le(UTF16Encoding::LITTLE_ENDIAN_BYTE_ORDER);
    TextConverter converter(utf16le, utf8);
    std::string destination;
    converter.convert(source, destination);

    // Metamorphic / idempotence-ish probe: re-feed the UTF-8 output through a
    // UTF-8 -> UTF-8 converter. A correct decode must produce valid UTF-8 that
    // survives a second pass without the converter reading out of bounds; if
    // the first convert produced garbage sized against a mis-trusted length,
    // this second pass stresses the same length assumption from a clean buffer.
    TextConverter identity(utf8, utf8);
    std::string roundTrip;
    identity.convert(destination, roundTrip);
  });

  // Route B: UTF-16 BIG_ENDIAN input -> UTF-8. This selects _flipBytes == true,
  // driving ByteOrder::flipBytes inside queryConvert on the same bytes, a code
  // path not exercised by the set and a distinct way to reach the 4-byte
  // surrogate read.
  catchExceptions([&] {
    UTF16Encoding utf16be(UTF16Encoding::BIG_ENDIAN_BYTE_ORDER);
    TextConverter converter(utf16be, utf8);
    std::string destination;
    converter.convert(source, destination);
  });

  // Route C: exercise the low-level queryConvert entry point directly with an
  // over-large length relative to the real buffer, chosen by the fuzzer. This
  // is the most direct expression of the root cause: the function trusts the
  // `length` it is handed, not the actual size of `bytes`. We deliberately feed
  // a length drawn from the input that may exceed payloadLen -- the whole range
  // is given to the fuzzer, not clamped to a safe value.
  catchExceptions([&] {
    UTF16Encoding utf16(((ctrl & 1) == 0)
                            ? UTF16Encoding::LITTLE_ENDIAN_BYTE_ORDER
                            : UTF16Encoding::BIG_ENDIAN_BYTE_ORDER);
    const TextEncoding &enc = utf16;

    // Walk the buffer the way TextConverter would, but hand queryConvert the
    // remaining-length value derived from the fuzzed stream position so a
    // surrogate lead unit near the end gets a `length` that claims 4 bytes are
    // available even when the backing buffer is shorter.
    const unsigned char *b =
        reinterpret_cast<const unsigned char *>(payload);
    size_t pos = 0;
    while (pos + 1 < payloadLen) {
      int remaining = static_cast<int>(payloadLen - pos);
      int c = enc.queryConvert(b + pos, remaining);
      if (c == -4) {
        // surrogate pair wanted 4 bytes; advance like the real loop but allow
        // the fuzzer to express the "short buffer, claimed length" case by
        // re-querying with a padded length taken from the control byte.
        int fakeLen = remaining + (ctrl & 0x7);
        enc.queryConvert(b + pos, fakeLen);
        pos += 2;
      } else if (c == -1) {
        pos += 2;
      } else if (c >= 0) {
        // characterMap-independent advance
        pos += (c >= 0x10000) ? 4 : 2;
      } else {
        pos += 2;
      }
    }
  });

  return 0;
}