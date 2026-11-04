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

// This harness drives the HTTP response/credentials parsing path straight into
// Poco::Net::HTTPCredentials::authenticate -> HTTPNTLMCredentials::authenticate
// -> createNTLMMessage -> NTLMCredentials::parseChallengeMessage, which is the
// region the fix touched. It keeps the reference harness's bytes->API mapping
// (raw bytes fed to HTTPResponse::read via a MemoryInputStream, no re-encoding)
// so the recorded PoC remains a valid seed, but it diverges by focusing the
// work on the NTLM authentication branch and by exercising it re-entrantly with
// fresh credential objects.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) return 0;

  NullOutputStream null;

  // Primary route: parse a raw HTTP response and run the credential
  // authentication machinery. The WWW-Authenticate: NTLM <base64> header in
  // the response causes HTTPCredentials::authenticate to dispatch into the
  // NTLM path, decode the base64 challenge, and call parseChallengeMessage.
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    // The response may or may not carry a Host header; guard it.
    try {
      request.setHost(response.get(Net::HTTPRequest::HOST));
    } catch (const std::exception &) {
      request.setHost("localhost");
    }

    Net::HTTPCredentials creds;
    creds.setUsername("user\\domain");
    creds.setPassword("password");
    creds.authenticate(request, response);
    creds.updateAuthInfo(request);
  });

  // Secondary route: same parsed response state, but run it through the proxy
  // authentication entry points too, which share HTTPNTLMCredentials internals
  // via a distinct Proxy-Authenticate header dispatch.
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    try {
      request.setHost(response.get(Net::HTTPRequest::HOST));
    } catch (const std::exception &) {
      request.setHost("localhost");
    }

    Net::HTTPCredentials creds("user", "secret");
    creds.proxyAuthenticate(request, response);
    creds.updateProxyAuthInfo(request);
  });

  // Re-entrant use: drive the same bytes through a freshly constructed
  // credentials object with a domain-qualified username (exercises
  // splitUsername + the full NTLMv2 formatting path when the challenge parses).
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost("example.com");

    Net::HTTPCredentials creds;
    creds.setUsername("DOMAIN\\administrator");
    creds.setPassword("");
    creds.authenticate(request, response);
    creds.authenticate(request, response); // second pass: re-entrant
  });

  return 0;
}