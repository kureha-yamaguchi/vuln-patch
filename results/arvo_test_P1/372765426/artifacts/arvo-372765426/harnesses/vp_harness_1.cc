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

// Direct route into the NTLM challenge parser. The PoC is an HTTP response
// containing a "WWW-Authenticate: NTLM <base64>" header; HTTPCredentials::
// authenticate() detects the NTLM scheme and hands the base64 to
// HTTPNTLMCredentials::createNTLMMessage() -> NTLMCredentials::
// parseChallengeMessage() -> TextConverter::convert() ->
// UTF16Encoding::queryConvert(). The root cause lives in parseChallengeMessage:
// the bounds check `targetDesc.offset + targetDesc.length > size` is computed in
// 32-bit arithmetic over attacker-controlled offset/length fields, so it can
// wrap and let `buffer + targetDesc.offset` run out of bounds while convert()
// still reads targetDesc.length bytes from it.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  NullOutputStream null;

  // --- Anchor: exactly the reference harness's bytes->API mapping ---
  // Parse (data,size) as an HTTP response and drive HTTPCredentials through it.
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    // Host may be absent; guard so we don't throw before reaching the NTLM path.
    try {
      request.setHost(response.get(Net::HTTPRequest::HOST));
    } catch (...) {
      request.setHost("localhost");
    }

    Net::HTTPCredentials creds;
    // This is the exact crash path: authenticate() -> NTLM -> parseChallenge.
    creds.authenticate(request, response);
    creds.updateAuthInfo(request);

    // --- Explore: re-drive the same parsed state through the sibling entry
    // points that share the challenge-parsing machinery. proxyAuthenticate
    // reaches the same NTLM parse logic via the Proxy-Authenticate header, and
    // re-invoking authenticate exercises re-entrant / repeated use of the same
    // credentials object against the same response.
    creds.proxyAuthenticate(request, response);
    creds.updateProxyAuthInfo(request);
    creds.authenticate(request, response);
  });

  // --- Explore: a second, cleaner instance so a fresh HTTPRequest flows
  // through the NTLM authenticate path. Using a different Host feeds a
  // different _host into createNTLMMessage/createNTLMContext branching and
  // lets mutations explore the targetInfo / unicode-target combinations that
  // decide which convert() overload is reached.
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_POST, "/auth");
    request.setHost("example.invalid");

    Net::HTTPCredentials creds("user\\domain", "secret");
    creds.authenticate(request, response);
  });

  return 0;
}