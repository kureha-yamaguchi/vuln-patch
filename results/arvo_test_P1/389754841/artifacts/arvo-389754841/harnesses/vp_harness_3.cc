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
#include "Poco/Net/NTLMCredentials.h"

using namespace Poco;

template <class F>
static void catchExceptions(const F &func) {
  try {
    func();
  } catch (const std::exception &) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Route 1 (NEW): drive the raw fuzz bytes directly into the NTLM challenge
  // parser via the base64 -> parseChallengeMessage path, bypassing the
  // HTTP response machinery entirely. This exercises the SAME root cause
  // (unchecked / overflow-prone BufferDesc offset+length arithmetic inside
  // parseChallengeMessage leading to string::assign over OOB pointers) but
  // enters through NTLMCredentials::fromBase64 + parseChallengeMessage,
  // call paths no accepted harness reaches.
  catchExceptions([&] {
    // Treat the whole input as a base64-ish blob to be decoded.
    std::string b64(reinterpret_cast<const char *>(data), size);
    std::vector<unsigned char> buffer = Net::NTLMCredentials::fromBase64(b64);
    if (!buffer.empty()) {
      Net::NTLMCredentials::ChallengeMessage challengeMsg;
      Net::NTLMCredentials::parseChallengeMessage(&buffer[0], buffer.size(),
                                                  challengeMsg);
    }
  });

  // Route 2 (NEW): feed the fuzz bytes *as raw NTLM challenge bytes* directly
  // into parseChallengeMessage (no base64 layer). The original PoC was already
  // a decoded NTLM message shape; letting the parser see raw bytes lets the
  // fuzzer explore BufferDesc offset/length combinations more freely, probing
  // sibling overflow conditions in the offset+length > size guard.
  catchExceptions([&] {
    if (size > 0) {
      Net::NTLMCredentials::ChallengeMessage challengeMsg2;
      Net::NTLMCredentials::parseChallengeMessage(data, size, challengeMsg2);
    }
  });

  // Anchor: reproduce the original entry path (WWW-Authenticate: NTLM ...)
  // so the recorded PoC still drives the known site. On a fixed build this
  // runs to completion and the fuzzer continues exploring routes 1 & 2.
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Net::HTTPRequest::HOST, ""));

    Net::HTTPCredentials creds;
    creds.setUsername("user");
    creds.setPassword("pass");
    creds.authenticate(request, response);
  });

  return 0;
}