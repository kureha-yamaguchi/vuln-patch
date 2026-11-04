#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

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
#include "Poco/UTF16Encoding.h"
#include "Poco/UTF8Encoding.h"

using namespace Poco;

template <class F>
static void catchExceptions(const F &func) {
  try {
    func();
  } catch (const std::exception &) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  NullOutputStream null;

  // ---- Route A (NEW): drive the fuzzed bytes straight into the
  //      UTF16 -> UTF8 TextConverter::convert path, exactly the way
  //      NTLMCredentials::parseChallengeMessage does, but as an
  //      independent public entry point. The source buffer is a real
  //      std::string whose length IS its true size, so queryConvert is
  //      handed an honest length argument -- any OOB read it performs is
  //      the library's own doing, not the harness's. We let the fuzzer
  //      drive surrogate boundaries, odd/even lengths and byte order.
  if (size >= 1) {
    unsigned char ctrl = data[0];
    const uint8_t *payload = data + 1;
    size_t plen = size - 1;

    // Build the real source string from fuzz bytes (no length lie).
    std::string source(reinterpret_cast<const char *>(payload), plen);

    // Fuzz-select byte order so we exercise the _flipBytes branch too.
    UTF16Encoding::ByteOrderType bo =
        (ctrl & 0x1) ? UTF16Encoding::LITTLE_ENDIAN_BYTE_ORDER
                     : UTF16Encoding::BIG_ENDIAN_BYTE_ORDER;

    catchExceptions([&] {
      UTF16Encoding utf16(bo);
      UTF8Encoding utf8;
      TextConverter converter(utf16, utf8);
      std::string dest;
      converter.convert(source, dest);
    });

    // Also drive the reverse configuration (utf16 as output) to widen
    // coverage of the encoding's convert() machinery from the same bytes.
    catchExceptions([&] {
      UTF8Encoding utf8;
      UTF16Encoding utf16(bo);
      TextConverter converter(utf8, utf16);
      std::string dest;
      converter.convert(source, dest);
    });
  }

  // ---- Route B (ANCHOR): keep the recorded PoC's bytes-to-API mapping
  //      so the seed still reaches parseChallengeMessage ->
  //      TextConverter::convert -> queryConvert through HTTP NTLM.
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Net::HTTPRequest::HOST));

    Net::HTTPCredentials creds;
    creds.authenticate(request, response);
    creds.proxyAuthenticate(request, response);
  });

  return 0;
}