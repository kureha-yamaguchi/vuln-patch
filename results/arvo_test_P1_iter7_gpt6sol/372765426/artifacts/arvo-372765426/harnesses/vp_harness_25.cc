#include "Poco/MemoryStream.h"
#include "Poco/Net/EscapeHTMLStream.h"
#include "Poco/Net/HTMLForm.h"
#include "Poco/Net/HTTPCredentials.h"
#include "Poco/Net/HTTPRequest.h"
#include "Poco/Net/HTTPResponse.h"
#include "Poco/Net/OAuth10Credentials.h"
#include "Poco/Net/OAuth20Credentials.h"
#include "Poco/NullStream.h"

#include "Poco/Net/HTTPNTLMCredentials.h"

#include <cstddef>
#include <cstdint>
#include <exception>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 4096) return 0;

  try {
    // Preserve the reference target's bytes-to-response mapping for the PoC.
    Poco::MemoryInputStream input(reinterpret_cast<const char *>(data), size);
    Poco::Net::HTTPResponse challengeResponse;
    challengeResponse.read(input);

    // Exercise the other HTTPResponse-overload mode first: a bare NTLM
    // challenge generates a negotiate message. The fuzz bytes become its
    // domain, driving formatNegotiateMessage before the anchored call.
    try {
      const std::string negotiateWire =
          "HTTP/1.1 401 Unauthorized\r\n"
          "WWW-Authenticate: NTLM\r\n"
          "Content-Length: 0\r\n"
          "\r\n";
      Poco::MemoryInputStream negotiateInput(negotiateWire.data(),
                                             negotiateWire.size());
      Poco::Net::HTTPResponse negotiateResponse;
      negotiateResponse.read(negotiateInput);

      Poco::Net::HTTPNTLMCredentials negotiator;
      negotiator.setUsername(
          std::string(reinterpret_cast<const char *>(data), size) + "\\user");
      Poco::Net::HTTPRequest negotiateRequest(
          Poco::Net::HTTPRequest::HTTP_GET, "/");
      negotiator.authenticate(negotiateRequest, negotiateResponse);
    } catch (const std::exception &) {
      // A rejected negotiate message must not suppress the anchored route.
    }

    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(challengeResponse.get(Poco::Net::HTTPRequest::HOST));

    Poco::Net::HTTPNTLMCredentials credentials;
    credentials.setUsername("user");
    credentials.setPassword("pass");
    credentials.authenticate(request, challengeResponse);
  } catch (const std::exception &) {
  }

  return 0;
}