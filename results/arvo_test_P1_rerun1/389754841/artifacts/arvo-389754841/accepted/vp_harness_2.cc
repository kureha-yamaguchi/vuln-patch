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
#include "Poco/Net/HTTPNTLMCredentials.h"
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
  // NEW ROUTE: drive the fuzzed bytes directly into HTTPNTLMCredentials's
  // two-argument authenticate(request, responseAuthParams) overload. This
  // reaches createNTLMMessage -> fromBase64 -> parseChallengeMessage along a
  // path that does NOT go through HTTPCredentials::authenticate's
  // WWW-Authenticate header dispatch, so the Base64 challenge body is taken
  // verbatim from the input rather than parsed out of an HTTP response.
  //
  // The reference-harness PoC embeds a "WWW-Authenticate:NTLM <base64>"
  // header; here we first parse that same header shape to recover the exact
  // base64 blob the original PoC carried, then feed it to the sibling entry
  // point. This keeps the PoC meaningful as a seed while opening a distinct
  // call route.

  // --- Route A: the sibling two-arg authenticate overload ---------------
  catchExceptions([&] {
    // Interpret the whole input as a raw NTLM auth-params string (the part
    // that would follow "NTLM " in a header). Carve it directly so mutations
    // of the base64 exercise parseChallengeMessage's buffer-descriptor math.
    std::string params(reinterpret_cast<const char *>(data), size);

    // Strip a leading "WWW-Authenticate:NTLM " / "NTLM " prefix if present so
    // the recorded PoC (which carries such framing) still produces a valid
    // base64 challenge body for this direct path.
    const std::string ntlmTag = "NTLM ";
    std::string::size_type pos = params.find(ntlmTag);
    if (pos != std::string::npos) {
      params = params.substr(pos + ntlmTag.size());
      // Cut at the first line break / whitespace boundary.
      std::string::size_type end = params.find_first_of("\r\n \t");
      if (end != std::string::npos) params = params.substr(0, end);
    }

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost("example.com");

    Net::HTTPNTLMCredentials ntlm("user", "pass");
    ntlm.setHost("example.com");
    // This calls createNTLMMessage(params) -> fromBase64 -> parseChallengeMessage.
    ntlm.authenticate(request, params);
  });

  // --- Route B (anchor): the original HTTP-response dispatch path --------
  // Keep the reference harness's bytes-to-API mapping so the recorded PoC
  // still reproduces the known crash on the vulnerable build, ensuring this
  // harness remains anchored while Route A explores.
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Net::HTTPRequest::HOST, "example.com"));

    Net::HTTPCredentials creds("user", "pass");
    creds.authenticate(request, response);
    creds.proxyAuthenticate(request, response);
  });

  return 0;
}