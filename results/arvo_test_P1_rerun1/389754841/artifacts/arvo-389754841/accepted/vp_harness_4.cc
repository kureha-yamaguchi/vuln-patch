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

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

using namespace Poco;

template <class F>
void catchExceptions(const F &func) {
  try {
    func();
  } catch (const std::exception &) {
  }
}

// Direct route into the NTLM message layer: bypass HTTPCredentials /
// HTTPNTLMCredentials and drive the fuzzed bytes straight through the
// Base64 decode -> parseChallengeMessage path, which is the real root of
// the SEGV. The vulnerable parser trusts the BufferDesc offset/length
// fields it reads out of the attacker-controlled buffer: it validates
// offset+length against size with 32-bit arithmetic that can wrap, then
// does message.target.assign(buffer+offset, buffer+offset+length), a
// pointer range outside the decoded buffer -> __assign_trivial SEGV.
//
// This harness takes a NEW route (NTLMCredentials::fromBase64 +
// parseChallengeMessage called directly, plus toBase64/splitUsername)
// and also keeps the original anchored route (HTTPCredentials::authenticate
// driven from a parsed HTTPResponse) so the recorded PoC remains a valid
// seed.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  NullOutputStream null;

  // ---- Route A: direct NTLM challenge parse from the raw fuzzed bytes.
  // Treat the whole input as a base64-ish NTLM challenge blob.
  catchExceptions([&] {
    std::string authParams(reinterpret_cast<const char *>(data), size);

    // fromBase64 is an uncovered depth-1 entry; feed it the raw string.
    std::vector<unsigned char> buffer = Net::NTLMCredentials::fromBase64(authParams);
    if (!buffer.empty()) {
      Net::NTLMCredentials::ChallengeMessage challengeMsg;
      // This is the crash-frame function, reached by a path the
      // HTTPCredentials harness does not exercise (no HTTP layering).
      Net::NTLMCredentials::parseChallengeMessage(&buffer[0], buffer.size(),
                                                  challengeMsg);
    }
  });

  // ---- Route A': also feed the raw bytes directly (not base64 decoded)
  // into the parser, so offset/length wrap can be hit with arbitrary
  // buffer contents the base64 alphabet would otherwise constrain.
  catchExceptions([&] {
    if (size > 0) {
      Net::NTLMCredentials::ChallengeMessage challengeMsg;
      Net::NTLMCredentials::parseChallengeMessage(data, size, challengeMsg);
    }
  });

  // ---- Route B: exercise splitUsername / toBase64 sibling helpers in the
  // same NTLMCredentials region, driven by the fuzzed input.
  catchExceptions([&] {
    std::string userField(reinterpret_cast<const char *>(data), size);
    std::string username, domain;
    Net::NTLMCredentials::splitUsername(userField, username, domain);

    // toBase64 round-trip on whatever bytes we decoded (if any).
    std::vector<unsigned char> buf = Net::NTLMCredentials::fromBase64(userField);
    std::string reEncoded = Net::NTLMCredentials::toBase64(buf);
    (void)reEncoded;
  });

  // ---- Route C (anchor): keep the original PoC mapping alive so the
  // recorded seed still drives the HTTPCredentials -> HTTPNTLMCredentials
  // -> createNTLMMessage -> parseChallengeMessage chain.
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Net::HTTPRequest::HOST));

    Net::HTTPCredentials creds;
    creds.setUsername("user");
    creds.setPassword("pass");
    creds.authenticate(request, response);
  });

  return 0;
}