#include "Poco/MemoryStream.h"
#include "Poco/Net/EscapeHTMLStream.h"
#include "Poco/Net/HTMLForm.h"
#include "Poco/Net/HTTPCredentials.h"
#include "Poco/Net/HTTPRequest.h"
#include "Poco/Net/HTTPResponse.h"
#include "Poco/Net/OAuth10Credentials.h"
#include "Poco/Net/OAuth20Credentials.h"
#include "Poco/NullStream.h"

#include "Poco/Net/DNS.h"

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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  NullOutputStream null;

  // NEW ROUTE (sibling caller of TextConverter::convert, not exercised by
  // the existing set): Poco::Net::DNS::decodeIDNLabel decodes an
  // attacker-controlled IDN label through the same TextConverter path that
  // reaches UTF16Encoding::queryConvert. It makes the identical
  // reported-length-vs-real-buffer-length assumption. We drive the whole
  // fuzz input into it as an ACE/punycode-style label before anchoring the
  // NTLM path, so on the fixed build this route is explored first.
  catchExceptions([&] {
    // Build an IDN-shaped label: "xn--" prefix plus fuzzed payload. The
    // decoder treats the body length as authoritative when converting.
    std::string label("xn--");
    label.append(reinterpret_cast<const char *>(data), size);
    std::string decoded = Net::DNS::decodeIDNLabel(label);
    (void)decoded;
  });

  // Also feed the raw bytes without a forced prefix, letting the fuzzer's
  // mutations discover other label shapes that reach the converter.
  catchExceptions([&] {
    std::string label(reinterpret_cast<const char *>(data), size);
    std::string decoded = Net::DNS::decodeIDNLabel(label);
    (void)decoded;
  });

  // HTTPRequest parsing (keep generic coverage alive).
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPRequest request;
    request.read(stream);
    request.write(null);
  });

  // HTTPResponse parsing.
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);
    response.write(null);
  });

  // ANCHOR: the recorded PoC's own route into the NTLM challenge decode.
  // Same bytes-to-API mapping as the reference harness so the seed stays
  // valid. This reproduces the known crash on the vulnerable build and, on
  // the fixed build, runs after the new DNS route has been explored.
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