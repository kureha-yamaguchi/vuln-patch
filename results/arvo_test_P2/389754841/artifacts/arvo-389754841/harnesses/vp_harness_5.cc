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
#include "Poco/Net/HTTPAuthenticationParams.h"
#include "Poco/Net/NTLMCredentials.h"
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
  NullOutputStream null;

  // Anchor route: keep the reference harness byte-to-API mapping exactly.
  // The recorded PoC is an HTTP response with a WWW-Authenticate: NTLM header.
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Net::HTTPRequest::HOST));

    Net::HTTPCredentials creds;
    creds.authenticate(request, response);
  });

  // NEW ROUTE: pull the NTLM challenge token out of the parsed response and
  // drive NTLMCredentials::fromBase64 -> parseChallengeMessage directly,
  // a path no accepted harness exercises. This reaches readBufferDesc and
  // the message.target/targetInfo .assign() inside the touched function
  // without going through HTTPNTLMCredentials::createNTLMMessage.
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    // Walk the WWW-Authenticate headers looking for an NTLM token.
    for (Net::HTTPResponse::ConstIterator iter =
             response.find(Net::HTTPAuthenticationParams::WWW_AUTHENTICATE);
         iter != response.end(); ++iter) {
      const std::string &hdr = iter->second;
      if (!Net::HTTPCredentials::isNTLMCredentials(hdr)) continue;

      // The NTLM scheme prefix is "NTLM " (5 chars) per HTTPCredentials.
      std::string token = hdr.substr(5);

      // Decode base64 and parse the challenge message directly.
      std::vector<unsigned char> buffer =
          Net::NTLMCredentials::fromBase64(token);
      if (buffer.empty()) continue;

      Net::NTLMCredentials::ChallengeMessage challengeMsg;
      bool ok = Net::NTLMCredentials::parseChallengeMessage(
          &buffer[0], buffer.size(), challengeMsg);

      if (ok) {
        // Oracle: a successfully parsed challenge must have produced a
        // 8-byte challenge field, and the declared target/targetInfo must
        // not exceed the raw buffer we handed in. Any correct implementation
        // keeps these consistent; a fix that only suppresses the SEGV but
        // still lets a bogus descriptor through would violate this.
        if (challengeMsg.challenge.size() != 8) {
          fprintf(stderr,
                  "[oracle:challenge-size] parsed challenge length %zu != 8\n",
                  challengeMsg.challenge.size());
          std::abort();
        }
        if (challengeMsg.target.size() > buffer.size()) {
          fprintf(stderr,
                  "[oracle:target-overflow] target len %zu > buffer %zu\n",
                  challengeMsg.target.size(), buffer.size());
          std::abort();
        }
        if (challengeMsg.targetInfo.size() > buffer.size()) {
          fprintf(stderr,
                  "[oracle:targetinfo-overflow] targetInfo len %zu > buffer %zu\n",
                  challengeMsg.targetInfo.size(), buffer.size());
          std::abort();
        }
      }
    }
  });

  // Also probe parseChallengeMessage with a raw-carved buffer so that the
  // fuzzer's mutations can reach the descriptor-bounds logic even when the
  // response doesn't carry a valid NTLM header. Keep this a distinct route
  // into readBufferDesc / the .assign() sites.
  catchExceptions([&] {
    if (size == 0) return;
    Net::NTLMCredentials::ChallengeMessage challengeMsg;
    Net::NTLMCredentials::parseChallengeMessage(
        reinterpret_cast<const unsigned char *>(data), size, challengeMsg);
  });

  return 0;
}