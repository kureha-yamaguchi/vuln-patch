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
  } catch (...) {
  }
}

// Drive the NTLM challenge parser directly through the public
// HTTPCredentials::authenticate path. The reference harness builds the
// HTTPResponse from the raw bytes and the PoC embeds a
// "WWW-Authenticate:NTLM <base64>" header, so the same (data,size) ->
// HTTPResponse mapping keeps the recorded PoC valid as a seed.
//
// Root cause under probe: NTLMCredentials::parseChallengeMessage trusts the
// targetDesc.offset / targetDesc.length fields from the attacker-controlled
// base64 challenge and does message.target.assign(buffer + offset,
// buffer + offset + length). The bounds check only validates
// offset + length > size and can overflow (wrap), so a crafted descriptor
// yields an out-of-range string::assign. Any header route that lands a
// crafted NTLM challenge in parseChallengeMessage is a sibling.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  NullOutputStream null;

  // Route 1: anchor path — same byte-to-API mapping as the reference harness,
  // but focused solely on the credentials authenticate() chain that reaches
  // parseChallengeMessage. This is the most direct route into the region.
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    try {
      request.setHost(response.get(Net::HTTPRequest::HOST));
    } catch (...) {
      request.setHost("localhost");
    }

    Net::HTTPCredentials creds;
    creds.setUsername("user");
    creds.setPassword("pass");
    creds.authenticate(request, response);
  });

  // Route 2: feed the NTLM challenge to HTTPNTLMCredentials-through-
  // HTTPCredentials a second way: construct a response whose
  // WWW-Authenticate value is derived directly from the payload bytes. This
  // lets mutations that are not valid full HTTP responses still reach the
  // challenge parser via a synthesised header, exercising a different slice
  // of base64 decode + parseChallengeMessage.
  catchExceptions([&] {
    std::string payload(reinterpret_cast<const char *>(data), size);

    Net::HTTPResponse response;
    // Build a minimal challenge header carrying the fuzzed base64 blob.
    // The "NTLM " prefix is what HTTPCredentials::isNTLMCredentials keys on.
    response.add(Net::HTTPAuthenticationParams::WWW_AUTHENTICATE,
                 "NTLM " + payload);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost("localhost");

    Net::HTTPCredentials creds;
    creds.setUsername("user@DOMAIN");
    creds.setPassword("secret");
    creds.authenticate(request, response);
  });

  // Route 3: same crafted challenge but exercised through the proxy
  // authenticate entry point, which walks a sibling header
  // (Proxy-Authenticate) into the identical HTTPNTLMCredentials chain.
  catchExceptions([&] {
    std::string payload(reinterpret_cast<const char *>(data), size);

    Net::HTTPResponse response;
    response.add("Proxy-Authenticate", "NTLM " + payload);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost("localhost");

    Net::HTTPCredentials creds;
    creds.setUsername("admin");
    creds.setPassword("pw");
    creds.proxyAuthenticate(request, response);
  });

  return 0;
}