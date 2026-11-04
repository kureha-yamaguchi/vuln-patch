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

// This harness drives the fuzzed bytes, parsed as an HTTP response, straight
// into Poco::Net::HTTPCredentials::authenticate -> HTTPNTLMCredentials ->
// NTLMCredentials::parseChallengeMessage, which is the touched region.
//
// The anchor PoC is an HTTP response containing a
//   WWW-Authenticate: NTLM <base64 challenge>
// header. HTTPCredentials::authenticate() finds that header, recognises the
// NTLM scheme, base64-decodes the challenge and feeds it to
// parseChallengeMessage. The patched bounds checks live there; the
// std::string::assign crash is reached via message.target.assign / 
// message.targetInfo.assign when a BufferDesc offset/length pair slips past
// the (incomplete) checks.
//
// We keep the reference harness's byte->API mapping (raw (data,size) read as an
// HTTP response) so the recorded PoC remains a valid seed, then diverge by
// driving the parsed state through the credential path more aggressively and
// re-entrantly to explore sibling overflow routes the fix may not cover.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  NullOutputStream null;

  // Primary route: HTTP response -> HTTPCredentials::authenticate -> NTLM.
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    // Use a host so the NTLM path can set it without throwing.
    std::string host;
    try {
      host = response.get(Net::HTTPRequest::HOST);
    } catch (...) {
      host = "example.com";
    }
    if (host.empty()) host = "example.com";
    request.setHost(host);

    Net::HTTPCredentials creds;
    // Provide credentials so splitUsername / hash code downstream is exercised.
    creds.authenticate(request, response);
    creds.updateAuthInfo(request);
    creds.proxyAuthenticate(request, response);
    creds.updateProxyAuthInfo(request);
  });

  // Sibling route 1: construct credentials with a non-empty user/password so
  // the authenticate path progresses past splitUsername into the hashing /
  // response-formatting code after a successful parseChallengeMessage.
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost("example.com\\user");

    Net::HTTPCredentials creds("domain\\user", "secret");
    creds.authenticate(request, response);
  });

  // Sibling route 2: re-entrant use of the same credentials object across two
  // authenticate() calls on the same parsed response, to probe state carried
  // between NTLM negotiate/challenge rounds.
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost("host.example");

    Net::HTTPCredentials creds("u", "p");
    creds.authenticate(request, response);
    creds.authenticate(request, response);
  });

  return 0;
}