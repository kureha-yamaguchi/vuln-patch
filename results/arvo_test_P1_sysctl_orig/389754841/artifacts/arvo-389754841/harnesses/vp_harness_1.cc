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

using namespace Poco;

template <class F>
static void catchExceptions(const F &func) {
  try {
    func();
  } catch (const std::exception &) {
  }
}

// Direct route into HTTPCredentials::authenticate -> HTTPNTLMCredentials
// -> createNTLMMessage -> NTLMCredentials::parseChallengeMessage.
//
// The crash is in parseChallengeMessage: targetDesc.offset/.length and
// targetInfoDesc.offset/.length are checked only via (offset + length > size)
// with 32-bit unsigned arithmetic, so a wraparound (offset + length overflows)
// passes the check while the subsequent
//   message.target.assign(buffer + offset, buffer + offset + length)
// reads far out of bounds. Any WWW-Authenticate: NTLM <base64> header whose
// decoded body is a valid-looking CHALLENGE message with overflowing descriptor
// values reaches the same assign().
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  NullOutputStream null;

  // Primary anchor: parse the fuzzed bytes as an HTTP response, then run the
  // full credential authentication path -- the same byte->API mapping as the
  // reference harness, so the recorded PoC remains a valid seed.
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    try {
      request.setHost(response.get(Net::HTTPRequest::HOST));
    } catch (const std::exception &) {
      // Host header may be absent; createNTLMMessage uses _host anyway.
    }

    Net::HTTPCredentials creds;
    creds.authenticate(request, response);
    creds.updateAuthInfo(request);
  });

  // Secondary route into the SAME region: drive the NTLM challenge directly
  // through HTTPCredentials::authenticate using a synthesised WWW-Authenticate
  // header whose NTLM token is the Base64 of the raw fuzz bytes. This exercises
  // parseChallengeMessage with attacker-controlled descriptor bytes that the
  // generic HTTP-response parse may never let through intact.
  catchExceptions([&] {
    // Build an HTTPResponse carrying an NTLM challenge whose Base64 body is the
    // fuzz input encoded via the library's own Base64 (go through a round-trip
    // of toBase64 is not public here, so hand a raw token and let the library
    // decode it; mutations that are valid Base64 of a CHALLENGE reach the bug).
    std::string token(reinterpret_cast<const char *>(data), size);
    // Strip characters that would break header value parsing.
    std::string sanitized;
    sanitized.reserve(token.size());
    for (char c : token) {
      if (c == '\r' || c == '\n' || c == '\0') continue;
      sanitized.push_back(c);
    }

    Net::HTTPResponse response(Net::HTTPResponse::HTTP_UNAUTHORIZED, "x");
    response.add("WWW-Authenticate", std::string("NTLM ") + sanitized);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost("example.com");

    Net::HTTPCredentials creds;
    creds.setUsername("user");
    creds.setPassword("pass");
    creds.authenticate(request, response);
    creds.updateAuthInfo(request);
  });

  // Tertiary route: proxy authentication path, which also funnels NTLM
  // challenges through HTTPNTLMCredentials::createNTLMMessage.
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    try {
      request.setHost(response.get(Net::HTTPRequest::HOST));
    } catch (const std::exception &) {
    }

    Net::HTTPCredentials creds;
    creds.setUsername("u");
    creds.setPassword("p");
    creds.proxyAuthenticate(request, response);
    creds.updateProxyAuthInfo(request);
  });

  return 0;
}