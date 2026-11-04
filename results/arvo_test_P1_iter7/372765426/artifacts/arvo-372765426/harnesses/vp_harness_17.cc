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
#include "Poco/Net/DNS.h"

using namespace Poco;

template <class F>
static void catchExceptions(const F &func) {
  try {
    func();
  } catch (...) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  NullOutputStream null;

  // NEW ROUTE into the touched region: Poco::Net::DNS::decodeIDNLabel is
  // another TextConverter::convert caller sharing the same length-trust
  // assumption that queryConvert relies on. No accepted harness calls it.
  // Drive the fuzzed bytes through it BEFORE the anchored NTLM call so that
  // on the fixed build (where the known NTLM crash is gone) the fuzzer keeps
  // exploring this IDN-decode decode path.
  catchExceptions([&] {
    // Construct an ACE / IDN-looking label from the raw fuzz bytes. The
    // "xn--" prefix selects the punycode decode branch which ultimately
    // feeds attacker-controlled-length text through TextConverter.
    std::string label;
    label.reserve(size + 4);
    label.append("xn--");
    label.append(reinterpret_cast<const char *>(data), size);
    std::string decoded = Net::DNS::decodeIDNLabel(label);
    (void)decoded;
  });

  // Also feed the raw bytes directly (no prefix) so mutations can reach the
  // encodeIDNLabel/decode machinery through other label shapes.
  catchExceptions([&] {
    std::string label(reinterpret_cast<const char *>(data), size);
    std::string decoded = Net::DNS::decodeIDNLabel(label);
    (void)decoded;
  });

  // ANCHOR: keep the reference harness's bytes->API mapping intact so the
  // recorded PoC remains a valid seed. This drives the same input through
  // HTTPCredentials::authenticate -> HTTPNTLMCredentials -> parseChallengeMessage
  // -> TextConverter::convert -> UTF16Encoding::queryConvert, exactly the
  // crash path, but only after the new IDN route above has run.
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