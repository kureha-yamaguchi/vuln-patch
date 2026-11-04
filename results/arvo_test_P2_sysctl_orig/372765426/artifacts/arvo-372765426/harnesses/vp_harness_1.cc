#include "Poco/MemoryStream.h"
#include "Poco/Net/EscapeHTMLStream.h"
#include "Poco/Net/HTMLForm.h"
#include "Poco/Net/HTTPCredentials.h"
#include "Poco/Net/HTTPRequest.h"
#include "Poco/Net/HTTPResponse.h"
#include "Poco/Net/OAuth10Credentials.h"
#include "Poco/Net/OAuth20Credentials.h"
#include "Poco/NullStream.h"

#include <cstdint>
#include <cstddef>
#include <string>

using namespace Poco;

template <class F>
void catchExceptions(const F &func) {
  try {
    func();
  } catch (const std::exception &) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  NullOutputStream null;

  // 1) Same mapping as the reference harness: whole input -> HTTPResponse.
  //    Drive the generic HTTPCredentials dispatcher (default, empty creds).
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Net::HTTPRequest::HOST));

    Net::HTTPCredentials creds;
    creds.authenticate(request, response);
    creds.updateAuthInfo(request);
    creds.proxyAuthenticate(request, response);
    creds.updateProxyAuthInfo(request);
  });

  // 2) Same input, but with a real username/password (domain-qualified) so the
  //    NTLM path goes past parseChallengeMessage into hash / response
  //    construction that consumes target and targetInfo.
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Net::HTTPRequest::HOST, "localhost"));

    Net::HTTPCredentials creds("DOMAIN\\user", "s3cr3t");
    creds.authenticate(request, response);
    creds.updateAuthInfo(request);
  });

  // 3) Proxy route via the dispatcher with credentials set
  //    (Proxy-Authenticate header -> NTLM).
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Net::HTTPRequest::HOST, "localhost"));

    Net::HTTPCredentials creds("user@domain", "pw");
    creds.proxyAuthenticate(request, response);
    creds.updateProxyAuthInfo(request);
  });

  // 4) Direct HTTPNTLMCredentials use (bypasses the dispatcher's scheme
  //    detection; repeated authenticate to exercise re-entrant state).
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Net::HTTPRequest::HOST, "localhost"));

    Net::HTTPNTLMCredentials ntlm;
    ntlm.setUsername("DOMAIN\\user");
    ntlm.setPassword("password");
    ntlm.setHost("localhost");
    catchExceptions([&] { ntlm.authenticate(request, response); });
    catchExceptions([&] { ntlm.authenticate(request, response); });
    catchExceptions([&] { ntlm.proxyAuthenticate(request, response); });
    request.write(null);
  });

  return 0;
}