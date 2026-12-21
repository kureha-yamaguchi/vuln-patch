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
#include "Poco/Net/NTLMCredentials.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 4096) return 0;

  Poco::Net::HTTPResponse response;
  try {
    // Preserve the reference harness's mapping of the PoC into an HTTP
    // response. Its NTLM parameter is passed to the direct-token overload.
    Poco::MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    response.read(stream);
  } catch (const std::exception &) {
    return 0;
  }

  Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
  request.setHost(response.get(Poco::Net::HTTPRequest::HOST));

  // Exercise negotiation before the challenge. Put fuzz bytes in the domain
  // so the negotiate-message formatter processes this input as well.
  try {
    Poco::Net::HTTPNTLMCredentials negotiation;
    const size_t domainSize = std::min(size, size_t(256));
    negotiation.setUsername(
        std::string(reinterpret_cast<const char *>(data), domainSize) + "\\u");
    Poco::Net::HTTPRequest negotiateRequest(
        Poco::Net::HTTPRequest::HTTP_GET, "/");
    negotiateRequest.setHost(request.getHost());
    negotiation.authenticate(negotiateRequest, std::string());
  } catch (const std::exception &) {
  }

  Poco::Net::HTTPNTLMCredentials direct;
  direct.setUsername("u");

  // A second, structurally complete Type-2 challenge exposes both descriptor
  // ranges and the flags to mutations, without constraining either offset or
  // length to the allocated buffer.
  if (size >= 36) {
    std::vector<unsigned char> challenge(48 + size - 36, 0);
    const unsigned char signature[12] = {
        'N', 'T', 'L', 'M', 'S', 'S', 'P', 0, 2, 0, 0, 0};
    std::copy(signature, signature + 12, challenge.begin());
    std::copy(data, data + 8, challenge.begin() + 12);

    uint32_t flags = 0x00080004u;  // Negotiate target and NTLM2 key.
    for (size_t i = 0; i < 4; ++i)
      flags |= uint32_t(data[8 + i]) << (8 * i);
    for (size_t i = 0; i < 4; ++i)
      challenge[20 + i] = static_cast<unsigned char>(flags >> (8 * i));

    std::copy(data + 12, data + 20, challenge.begin() + 24);
    std::copy(data + 20, data + 28, challenge.begin() + 32);
    std::copy(data + 28, data + 36, challenge.begin() + 40);
    std::copy(data + 36, data + size, challenge.begin() + 48);

    try {
      Poco::Net::HTTPRequest craftedRequest(
          Poco::Net::HTTPRequest::HTTP_GET, "/");
      craftedRequest.setHost(request.getHost());
      direct.authenticate(
          craftedRequest, Poco::Net::NTLMCredentials::toBase64(challenge));
    } catch (const std::exception &) {
    }
  }

  // Keep the recorded PoC's original bytes-to-parser path intact, but enter
  // NTLM through authenticate(request, responseAuthParams), not through an
  // HTTPResponse authentication overload.
  try {
    Poco::Net::HTTPResponse::ConstIterator header =
        response.find("WWW-Authenticate");
    if (header != response.end() &&
        header->second.compare(0, 5, "NTLM ") == 0) {
      direct.authenticate(request, header->second.substr(5));
    }
  } catch (const std::exception &) {
  }

  return 0;
}