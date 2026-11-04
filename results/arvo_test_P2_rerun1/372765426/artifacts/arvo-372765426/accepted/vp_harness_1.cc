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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  NullOutputStream null;

  // Anchor: drive the raw (data,size) bytes through the same credential
  // authentication path the reference harness uses, which is what carried the
  // recorded PoC into NTLMCredentials::parseChallengeMessage ->
  // TextConverter::convert -> UTF16Encoding::queryConvert.
  //
  // The reference harness parses an HTTPResponse from the bytes, extracts the
  // WWW-Authenticate header, and calls HTTPCredentials::authenticate. We keep
  // that exact bytes-to-API mapping so the PoC remains a valid seed.
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    // Use the parsed Host header if present; fall back to a fixed host so the
    // NTLM credentials object always has a host and reaches createNTLMMessage.
    std::string host;
    try {
      host = response.get(Net::HTTPRequest::HOST);
    } catch (const std::exception &) {
      host = "example.com";
    }
    if (host.empty()) host = "example.com";
    request.setHost(host);

    Net::HTTPCredentials creds;
    // Give it some credentials so the NTLM branch proceeds past username split.
    creds.authenticate(request, response);
  });

  // Explore route #1: feed the same parsed WWW-Authenticate header directly to
  // the proxy-authentication path, which also funnels NTLM challenges through
  // parseChallengeMessage via a different entry point (proxyAuthenticate uses
  // the Proxy-Authenticate header, but re-driving the credentials object this
  // way exercises re-entrant / repeated use of the same parsed state).
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    std::string host;
    try {
      host = response.get(Net::HTTPRequest::HOST);
    } catch (const std::exception &) {
      host = "example.com";
    }
    if (host.empty()) host = "example.com";
    request.setHost(host);

    Net::HTTPCredentials creds;
    // Repeated authenticate calls: same bytes, re-driven credential state.
    creds.authenticate(request, response);
    creds.proxyAuthenticate(request, response);
    creds.authenticate(request, response);
  });

  // Explore route #2: construct an HTTPResponse manually and inject the raw
  // bytes as the NTLM challenge token after the "NTLM " prefix. This drives the
  // credentials path with an attacker-controlled base64 blob regardless of
  // whether the original bytes parsed as a valid HTTP response, widening the
  // set of (offset,length) BufferDesc values reaching parseChallengeMessage.
  catchExceptions([&] {
    std::string token(reinterpret_cast<const char *>(data), size);
    // Strip CR/LF so it stays a single header value.
    for (size_t i = 0; i < token.size(); ++i) {
      if (token[i] == '\r' || token[i] == '\n') token[i] = 'A';
    }

    Net::HTTPResponse response(Net::HTTPResponse::HTTP_UNAUTHORIZED, "x");
    response.add("WWW-Authenticate", std::string("NTLM ") + token);
    response.add(Net::HTTPRequest::HOST, "example.com");

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost("example.com");

    Net::HTTPCredentials creds;
    creds.authenticate(request, response);
  });

  return 0;
}