#include "Poco/MemoryStream.h"
#include "Poco/Net/EscapeHTMLStream.h"
#include "Poco/Net/HTMLForm.h"
#include "Poco/Net/HTTPCredentials.h"
#include "Poco/Net/HTTPRequest.h"
#include "Poco/Net/HTTPResponse.h"
#include "Poco/Net/OAuth10Credentials.h"
#include "Poco/Net/OAuth20Credentials.h"
#include "Poco/NullStream.h"

#include <cstddef>
#include <cstdint>
#include <exception>
#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 6 || size > 4096) return 0;

  // Construct a Type-2 challenge with an in-bounds UTF-16LE target. The
  // target-info length and offset remain unrestricted fuzz-controlled fields.
  std::vector<unsigned char> challenge(50, 0);
  const char signature[] = "NTLMSSP";
  for (size_t i = 0; i < 7; ++i)
    challenge[i] = static_cast<unsigned char>(signature[i]);
  challenge[8] = 2;   // Challenge message.
  challenge[12] = 2;  // Target length.
  challenge[14] = 2;  // Target allocated length.
  challenge[16] = 48; // Target offset.
  challenge[20] = 0x05; // Unicode and negotiated target.
  challenge[22] = 0x88; // NTLMv2 key and target-info negotiation.
  challenge[24] = 1;    // Server challenge.
  challenge[40] = data[0];
  challenge[41] = data[1];
  for (size_t i = 0; i < 4; ++i) challenge[44 + i] = data[2 + i];
  challenge[48] = 'A';
  challenge[49] = 0; // In-bounds UTF-16LE target name.
  for (size_t i = 6; i < size && i < 262; ++i)
    challenge.push_back(data[i]);

  try {
    const std::string token = Poco::Net::NTLMCredentials::toBase64(challenge);
    const std::string wire =
        "HTTP/1.1 407 Proxy Authentication Required\r\n"
        "Proxy-Authenticate: NTLM " + token + "\r\n"
        "WWW-Authenticate: NTLM " + token + "\r\n\r\n";

    Poco::MemoryInputStream stream(wire.data(), wire.size());
    Poco::Net::HTTPResponse response;
    response.read(stream);

    // Exercise the proxy-header route before the anchored call.
    try {
      Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
      request.setHost("fuzz.invalid");
      Poco::Net::HTTPCredentials creds;
      creds.proxyAuthenticate(request, response);
    } catch (const std::exception &) {
    }

    try {
      Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
      request.setHost("fuzz.invalid");
      Poco::Net::HTTPCredentials creds;
      creds.authenticate(request, response);
    } catch (const std::exception &) {
    }
  } catch (const std::exception &) {
  }

  // Preserve the reference target's raw bytes-to-HTTPResponse mapping so the
  // recorded PoC remains an anchor, without embedding or re-encoding it.
  try {
    Poco::MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Poco::Net::HTTPResponse response;
    response.read(stream);

    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Poco::Net::HTTPRequest::HOST));

    Poco::Net::HTTPCredentials creds;
    creds.authenticate(request, response);
    creds.updateAuthInfo(request);
    creds.proxyAuthenticate(request, response);
    creds.updateProxyAuthInfo(request);
  } catch (const std::exception &) {
  }

  return 0;
}