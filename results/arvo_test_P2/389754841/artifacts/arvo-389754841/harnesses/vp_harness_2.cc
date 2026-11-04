#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "Poco/MemoryStream.h"
#include "Poco/Net/HTTPCredentials.h"
#include "Poco/Net/HTTPRequest.h"
#include "Poco/Net/HTTPResponse.h"
#include "Poco/Net/NTLMCredentials.h"
#include "Poco/Net/HTTPNTLMCredentials.h"
#include "Poco/NullStream.h"

using namespace Poco;

template <class F>
static void catchExceptions(const F &func) {
  try {
    func();
  } catch (const std::exception &) {
  } catch (...) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Interpret the fuzz input as an HTTP response (same bytes-to-API mapping as
  // the reference harness's PoC: the PoC is a full response containing a
  // WWW-Authenticate: NTLM <base64> line). From that we extract the NTLM
  // challenge parameter and drive it through routes the reference harness
  // does NOT take.

  std::string input(reinterpret_cast<const char *>(data), size);

  // Route 1: parse the response, then feed the raw NTLM challenge string
  // DIRECTLY into HTTPNTLMCredentials::authenticate — a different public
  // entry point than HTTPCredentials::authenticate used by the reference
  // harness. This exercises HTTPNTLMCredentials::createNTLMMessage ->
  // fromBase64 -> parseChallengeMessage along a route not previously driven.
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    // Pull the NTLM auth param out of the response, if present.
    std::string ntlmParam;
    for (Net::HTTPResponse::ConstIterator it =
             response.find(Net::HTTPAuthenticationParams::WWW_AUTHENTICATE);
         it != response.end(); ++it) {
      const std::string &hdr = it->second;
      if (hdr.size() >= 5 &&
          (hdr.compare(0, 5, "NTLM ") == 0 || hdr.compare(0, 4, "NTLM") == 0)) {
        if (hdr.size() > 5)
          ntlmParam = hdr.substr(5);
        break;
      }
    }

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    std::string host;
    try {
      host = response.get(Net::HTTPRequest::HOST);
    } catch (...) {
    }
    if (host.empty()) host = "example.com";
    request.setHost(host);

    Net::HTTPNTLMCredentials ntlm("user\\domain", "password");
    ntlm.setHost(host);
    // Direct NTLM entry point with the extracted (or raw) challenge string.
    ntlm.authenticate(request, ntlmParam);
  });

  // Route 2: Drive the NTLMCredentials static API directly. Decode the whole
  // input as base64 and run parseChallengeMessage on it. This reaches the
  // touched function through NTLMCredentials::fromBase64 + parseChallengeMessage
  // without going through the HTTP response machinery at all — a distinct route
  // into the same region (the __assign_trivial / target.assign site).
  catchExceptions([&] {
    // Try to locate an embedded base64 blob after "NTLM " if the input looks
    // like a header; otherwise decode the whole input.
    std::string b64;
    size_t pos = input.find("NTLM ");
    if (pos != std::string::npos) {
      size_t start = pos + 5;
      size_t end = input.find_first_of("\r\n", start);
      if (end == std::string::npos) end = input.size();
      b64 = input.substr(start, end - start);
    } else {
      b64 = input;
    }
    if (b64.empty()) return;

    std::vector<unsigned char> buffer = Net::NTLMCredentials::fromBase64(b64);
    if (buffer.empty()) return;

    Net::NTLMCredentials::ChallengeMessage challengeMsg;
    bool ok = Net::NTLMCredentials::parseChallengeMessage(
        &buffer[0], buffer.size(), challengeMsg);

    if (ok) {
      // Oracle: if parse succeeded, the declared target/targetInfo buffer
      // descriptors must have stayed within the source buffer. A correct
      // implementation can never have copied a region that lies outside the
      // decoded buffer. We cannot read the BufferDesc directly, but we can
      // assert the extracted strings are no larger than the source buffer:
      // any assembled target/targetInfo longer than the whole input buffer
      // implies an out-of-bounds read occurred.
      if (challengeMsg.target.size() > buffer.size() ||
          challengeMsg.targetInfo.size() > buffer.size()) {
        fprintf(stderr,
                "[oracle:ntlm-bufdesc] parsed field exceeds source buffer: "
                "target=%zu targetInfo=%zu buffer=%zu\n",
                challengeMsg.target.size(), challengeMsg.targetInfo.size(),
                buffer.size());
        std::abort();
      }
    }
  });

  return 0;
}