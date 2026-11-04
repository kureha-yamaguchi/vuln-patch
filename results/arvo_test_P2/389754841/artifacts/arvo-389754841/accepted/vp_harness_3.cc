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
#include "Poco/Net/NTLMCredentials.h"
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
  // ---------------------------------------------------------------------------
  // Route 1 (NEW): drive the raw (data,size) bytes directly into the touched
  // region via the low-level NTLMCredentials static API, bypassing the HTTP
  // wrapper that the reference harness uses. The PoC still maps byte-for-byte:
  // the challenge token in the PoC is a base64 string, so feeding the whole
  // input (which contains the "TlRMTVNTUAAC..." token region) as a candidate
  // base64 string lets fromBase64 + parseChallengeMessage reach the same
  // __assign_trivial crash site along a different call chain.
  // ---------------------------------------------------------------------------
  catchExceptions([&] {
    std::string base64(reinterpret_cast<const char *>(data), size);

    // fromBase64 (uncovered) -> buffer
    std::vector<unsigned char> buffer = Net::NTLMCredentials::fromBase64(base64);
    if (!buffer.empty()) {
      // parseChallengeMessage (touched region) directly on decoded bytes.
      Net::NTLMCredentials::ChallengeMessage challengeMsg;
      bool ok = Net::NTLMCredentials::parseChallengeMessage(
          &buffer[0], buffer.size(), challengeMsg);

      if (ok) {
        // Exercise formatting / round-trip helpers that no accepted harness
        // calls, feeding the parsed state back through the API.
        Net::NTLMCredentials::NegotiateMessage negMsg;
        negMsg.domain = challengeMsg.target;
        std::vector<unsigned char> negBuf =
            Net::NTLMCredentials::formatNegotiateMessage(negMsg);

        // toBase64 (uncovered) and base64 round-trip oracle.
        std::string reencoded = Net::NTLMCredentials::toBase64(negBuf);
        std::vector<unsigned char> redecoded =
            Net::NTLMCredentials::fromBase64(reencoded);

        if (redecoded.size() != negBuf.size()) {
          fprintf(stderr,
                  "[oracle:base64-roundtrip] size mismatch %zu != %zu\n",
                  redecoded.size(), negBuf.size());
          std::abort();
        }
        if (!negBuf.empty() &&
            std::memcmp(&redecoded[0], &negBuf[0], negBuf.size()) != 0) {
          fprintf(stderr,
                  "[oracle:base64-roundtrip] content mismatch after "
                  "toBase64/fromBase64\n");
          std::abort();
        }
      }
    }
  });

  // ---------------------------------------------------------------------------
  // Route 1b (NEW): splitUsername helper, exercised with a candidate string
  // carved from the input. Independent uncovered entry point in the region.
  // ---------------------------------------------------------------------------
  catchExceptions([&] {
    std::string userAndDomain(reinterpret_cast<const char *>(data), size);
    std::string user, domain;
    Net::NTLMCredentials::splitUsername(userAndDomain, user, domain);
  });

  // ---------------------------------------------------------------------------
  // Route 2 (anchor): keep the reference harness's HTTP-level route so the
  // recorded PoC (a raw HTTP response with a WWW-Authenticate: NTLM header)
  // still reaches HTTPCredentials::authenticate -> createNTLMMessage ->
  // parseChallengeMessage exactly as it did originally. Same bytes-to-API
  // mapping, run AFTER the new routes so on the fixed build the new routes
  // get explored even when this one no longer crashes.
  // ---------------------------------------------------------------------------
  catchExceptions([&] {
    NullOutputStream null;
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Net::HTTPRequest::HOST, ""));

    Net::HTTPCredentials creds;
    creds.authenticate(request, response);
    creds.updateAuthInfo(request);
  });

  return 0;
}