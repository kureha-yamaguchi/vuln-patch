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
#include "Poco/Net/NTLMCredentials.h"
#include "Poco/Net/HTTPNTLMCredentials.h"
#include "Poco/Net/HTTPAuthenticationParams.h"
#include "Poco/NullStream.h"

using namespace Poco;

template <class F>
static void catchExceptions(const F &func) {
  try {
    func();
  } catch (const std::exception &) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Treat the whole input as an HTTP response (same byte mapping as the
  // reference harness / recorded PoC), then take a DIFFERENT route into the
  // touched region: pull the NTLM auth parameter out and feed it straight
  // into HTTPNTLMCredentials::createNTLMMessage, instead of going through the
  // generic HTTPCredentials::authenticate dispatcher.
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    // Extract the NTLM token directly from the WWW-Authenticate header via
    // HTTPAuthenticationParams -- a sibling entry point not used by the
    // accepted harnesses.
    std::string ntlmParam;
    for (Net::HTTPResponse::ConstIterator it =
             response.find(Net::HTTPAuthenticationParams::WWW_AUTHENTICATE);
         it != response.end(); ++it) {
      const std::string &hdr = it->second;
      if (Net::HTTPCredentials::isNTLMCredentials(hdr)) {
        // Strip the "NTLM " scheme prefix exactly like HTTPNTLMCredentials.
        ntlmParam = hdr.substr(5);
        break;
      }
    }

    // Drive the NTLM credentials object directly. createNTLMMessage parses
    // the base64 challenge and reaches parseChallengeMessage ->
    // TextConverter::convert -> UTF16Encoding::queryConvert along a route
    // distinct from HTTPCredentials::authenticate.
    Net::HTTPNTLMCredentials ntlm("user\\domain", "password");
    ntlm.setHost("host");

    // Trim leading spaces that the dispatcher would otherwise skip, keeping
    // the token the same so the PoC bytes stay meaningful.
    std::string token = ntlmParam;
    while (!token.empty() && (token[0] == ' ' || token[0] == '\t'))
      token.erase(0, 1);

    // Anchor: this call reaches the touched parseChallengeMessage region.
    std::string result = ntlm.createNTLMMessage(token);
    (void)result;
  });

  // Sibling route-in: exercise the base64 helpers that feed
  // parseChallengeMessage, and check a round-trip relation. This drives the
  // same bytes through fromBase64/toBase64 without the HTTP layer.
  catchExceptions([&] {
    // Build a candidate base64 string from the raw bytes themselves.
    std::string b64(reinterpret_cast<const char *>(data), size);

    std::vector<unsigned char> decoded = Net::NTLMCredentials::fromBase64(b64);
    if (!decoded.empty()) {
      // Metamorphic: re-encoding a decoded buffer then decoding again must be
      // stable (idempotence of decode on canonical encodings).
      std::string reenc = Net::NTLMCredentials::toBase64(decoded);
      std::vector<unsigned char> decoded2 =
          Net::NTLMCredentials::fromBase64(reenc);
      if (decoded2 != decoded) {
        fprintf(stderr,
                "[oracle:base64-roundtrip] decode(encode(decode(x))) != "
                "decode(x)\n");
        std::abort();
      }

      // Drive the decoded buffer straight into parseChallengeMessage -- the
      // touched function -- bypassing all the HTTP/base64 wrapping. This is a
      // distinct innermost entry path into the region.
      Net::NTLMCredentials::ChallengeMessage challengeMsg;
      bool ok = Net::NTLMCredentials::parseChallengeMessage(
          &decoded[0], decoded.size(), challengeMsg);
      (void)ok;
    }
  });

  // Another route-in: splitUsername, which createNTLMMessage calls and which
  // is not touched by the accepted harnesses. Feed it fuzzed bytes.
  catchExceptions([&] {
    std::string combined(reinterpret_cast<const char *>(data), size);
    std::string user, domain;
    Net::NTLMCredentials::splitUsername(combined, user, domain);
    (void)user;
    (void)domain;
  });

  return 0;
}