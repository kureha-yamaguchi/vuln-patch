#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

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
#include "Poco/UTF8Encoding.h"

using namespace Poco;

template <class F>
static void catchExceptions(const F &func) {
  try {
    func();
  } catch (const std::exception &) {
  }
}

// Mirror the name-mapping that PDF::TemplateHandler::transcode performs when it
// selects an output encoding via TextEncoding::byName. We drive attacker text
// into a UTF-8 -> named-output converter, reaching the SAME TextConverter::convert
// / queryConvert region as the H7 site, through the declared public API.
static const char *kEncodingNames[] = {
    "UTF-16",   "UTF-16LE", "UTF-16BE", "UTF16",
    "UTF-8",    "UTF-32",   "UTF-32LE", "UTF-32BE",
    "ASCII",    "Latin1",   "Latin9",   "windows-1252",
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ---------------------------------------------------------------------------
  // NEW ROUTE: TextConverter driven with a by-name output encoding, exactly as
  // PDF::TemplateHandler::transcode constructs it (UTF-8 in, named out). The
  // fuzzer owns both the encoding-name selector and the text payload. This
  // exercises the same length-trust decode region without the NTLM entry path.
  // ---------------------------------------------------------------------------
  if (size >= 1) {
    const uint8_t sel = data[0];
    const size_t nNames = sizeof(kEncodingNames) / sizeof(kEncodingNames[0]);

    // Text node content is the remainder of the fuzz input, verbatim.
    std::string text(reinterpret_cast<const char *>(data + 1), size - 1);

    // Output encoding chosen by name, like transcode()'s byName(mapEncoding()).
    const char *outName = kEncodingNames[sel % nNames];

    catchExceptions([&] {
      UTF8Encoding inEncoding;
      TextEncoding &outEncoding = TextEncoding::byName(outName);
      TextConverter converter(inEncoding, outEncoding);
      std::string result;
      converter.convert(text, result);
    });

    // Reverse direction: named encoding as INPUT, UTF-8 out. This is the decode
    // path (UTF16Encoding::queryConvert reads the source bytes) and is where the
    // length-trust assumption bites: the TextIterator walks `text` with the
    // selected input encoding.
    catchExceptions([&] {
      TextEncoding &inEncoding = TextEncoding::byName(outName);
      UTF8Encoding outEncoding;
      TextConverter converter(inEncoding, outEncoding);
      std::string result;
      converter.convert(text, result);
    });

    // Metamorphic oracle: for a correct converter, converting the SAME text
    // twice with the SAME encodings must yield identical output. A non-
    // deterministic / OOB-influenced read (reading past the backing buffer)
    // can make two runs disagree even without a hard crash.
    catchExceptions([&] {
      UTF8Encoding inEncoding;
      TextEncoding &outEncoding = TextEncoding::byName(outName);
      TextConverter c1(inEncoding, outEncoding);
      TextConverter c2(inEncoding, outEncoding);
      std::string r1, r2;
      c1.convert(text, r1);
      c2.convert(text, r2);
      if (r1 != r2) {
        fprintf(stderr,
                "[oracle:textconverter-nondeterministic] same input/encoding "
                "produced differing output (%zu vs %zu bytes)\n",
                r1.size(), r2.size());
        std::abort();
      }
    });
  }

  // ---------------------------------------------------------------------------
  // ANCHOR: preserve the reference harness's bytes->API mapping so the recorded
  // PoC remains a valid seed and the NTLM challenge path (the originally-found
  // root cause) is still reachable from the same input on the vulnerable build.
  // ---------------------------------------------------------------------------
  NullOutputStream null;

  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Net::HTTPRequest::HOST));

    Net::HTTPCredentials creds;
    creds.authenticate(request, response);
    creds.updateAuthInfo(request);
    creds.proxyAuthenticate(request, response);
    creds.updateProxyAuthInfo(request);
  });

  return 0;
}