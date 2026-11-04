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

// Drive the fuzzed bytes straight into the NTLM challenge parsing path.
// The PoC is an HTTP response whose WWW-Authenticate: NTLM <base64> header
// carries a crafted CHALLENGE message. HTTPCredentials::authenticate ->
// HTTPNTLMCredentials::authenticate -> createNTLMMessage ->
// NTLMCredentials::parseChallengeMessage, which reads targetDesc.offset /
// .length from attacker data and passes buffer+offset with length length to
// TextConverter::convert -> UTF16Encoding::queryConvert. The offset+length
// overlap-with-size check can overflow (UInt32 + UInt32 vs size_t), so an
// out-of-bounds pointer reaches queryConvert. Any WWW-Authenticate value the
// fuzzer mutates into a valid-signature challenge with a bad buffer descriptor
// is a sibling of the recorded crash.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  NullOutputStream null;

  // Primary anchor: same byte mapping as the reference harness's credentials
  // path -- parse the fuzz bytes as an HTTPResponse and run authenticate(),
  // which reaches parseChallengeMessage via the WWW-Authenticate NTLM header.
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    // Guard: setHost needs a host; fall back if missing.
    std::string host;
    try {
      host = response.get(Net::HTTPRequest::HOST);
    } catch (...) {
      host = "example.com";
    }
    request.setHost(host.empty() ? "example.com" : host);

    Net::HTTPCredentials creds;
    creds.authenticate(request, response);
    creds.updateAuthInfo(request);
  });

  // Sibling route 1: the proxy-authenticate entry point drives the very same
  // NTLM challenge parser through a different header
  // (Proxy-Authenticate / Proxy-Authorization) and a different dispatch call.
  // Same root cause, different call path -- not exercised by the primary path.
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    std::string host;
    try {
      host = response.get(Net::HTTPRequest::HOST);
    } catch (...) {
      host = "example.com";
    }
    request.setHost(host.empty() ? "example.com" : host);

    Net::HTTPCredentials creds;
    creds.proxyAuthenticate(request, response);
    creds.updateProxyAuthInfo(request);
  });

  // Sibling route 2: re-entrant / repeated authentication. Re-running
  // authenticate() on the same credentials object after a first pass drives
  // the NTLM state machine (createNTLMMessage with a non-empty challenge,
  // _pNTLMContext handling) through a second parse of the same challenge,
  // exercising the parser under a different internal state.
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    std::string host;
    try {
      host = response.get(Net::HTTPRequest::HOST);
    } catch (...) {
      host = "example.com";
    }
    request.setHost(host.empty() ? "example.com" : host);

    Net::HTTPCredentials creds("user", "pass");
    creds.authenticate(request, response);
    // second pass against the same challenge, different request object
    Net::HTTPRequest request2(Net::HTTPRequest::HTTP_POST, "/x");
    request2.setHost(host.empty() ? "example.com" : host);
    creds.authenticate(request2, response);
  });

  // Sibling route 3: construct the WWW-Authenticate value directly from the
  // raw fuzz bytes (treated as the base64 challenge blob) and feed it through
  // an explicitly-built HTTPResponse. This lets the fuzzer reach the NTLM
  // challenge parser even when the bytes don't form a well-formed full
  // response header, widening the input space that hits the same root cause.
  catchExceptions([&] {
    std::string blob(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response(Net::HTTPResponse::HTTP_UNAUTHORIZED, "Unauthorized");
    response.add(Net::HTTPRequest::HOST, "example.com");
    response.add("WWW-Authenticate", std::string("NTLM ") + blob);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost("example.com");

    Net::HTTPCredentials creds("user", "pass");
    creds.authenticate(request, response);
  });

  return 0;
}