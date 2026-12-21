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

#include <cstddef>
#include <cstdint>
#include <exception>
#include <string>
#include <vector>

namespace {

void put16(std::vector<unsigned char>& bytes, std::size_t pos,
           std::uint16_t value) {
  bytes[pos] = static_cast<unsigned char>(value);
  bytes[pos + 1] = static_cast<unsigned char>(value >> 8);
}

void put32(std::vector<unsigned char>& bytes, std::size_t pos,
           std::uint32_t value) {
  for (unsigned i = 0; i < 4; ++i)
    bytes[pos + i] = static_cast<unsigned char>(value >> (8 * i));
}

std::uint32_t read32(const uint8_t* data) {
  return std::uint32_t(data[0]) |
         (std::uint32_t(data[1]) << 8) |
         (std::uint32_t(data[2]) << 16) |
         (std::uint32_t(data[3]) << 24);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 14 || size > 4096) return 0;

  // Exercise the negotiate-message route with this input before presenting
  // either challenge. It reaches formatNegotiateMessage rather than the
  // already-covered challenge-parsing route.
  try {
    Poco::Net::NTLMCredentials::NegotiateMessage negotiate;
    negotiate.domain.assign(reinterpret_cast<const char*>(data), size);
    Poco::Net::NTLMCredentials::formatNegotiateMessage(negotiate);

    Poco::Net::HTTPNTLMCredentials credentials;
    credentials.setUsername(
        std::string(reinterpret_cast<const char*>(data), size));
    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    request.setHost("localhost");
    Poco::Net::HTTPResponse emptyResponse;
    credentials.authenticate(request, emptyResponse);
  } catch (const std::exception&) {
  }

  // Type-2 challenge: the target name is in bounds. The separate target-info
  // descriptor is controlled by the input, including offsets near UINT32_MAX.
  std::vector<unsigned char> challenge(48, 0);
  const char signature[] = "NTLMSSP";
  for (unsigned i = 0; i < 7; ++i)
    challenge[i] = static_cast<unsigned char>(signature[i]);
  put32(challenge, 8, 2);
  put16(challenge, 12, 1);
  put16(challenge, 14, 1);
  put32(challenge, 16, 48);
  put32(challenge, 20, 0x00880004u);  // TARGET, NTLM2_KEY, TARGET_INFO
  for (unsigned i = 0; i < 8; ++i)
    challenge[24 + i] = data[i];

  // The second mode exposes the entire 16-bit length and 32-bit offset
  // ranges. The first also makes wrapping offsets accessible from a
  // single-byte mutation of the supplied seed.
  const bool wrappingMode = (data[4] & 1) != 0;
  const std::uint16_t infoLength =
      std::uint16_t(data[2]) |
      (std::uint16_t(wrappingMode ? data[3] >> 4 : data[3]) << 8);
  const std::uint32_t infoOffset =
      wrappingMode ? std::uint32_t(data[0]) * 0x01010101u
                   : read32(data + 10);
  put16(challenge, 40, infoLength);
  put16(challenge, 42, infoLength);
  put32(challenge, 44, infoOffset);

  challenge.insert(challenge.end(), data + 5, data + size);

  try {
    const std::string token =
        Poco::Net::NTLMCredentials::toBase64(challenge);
    const std::string wire =
        "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM " +
        token + "\r\n\r\n";
    Poco::MemoryInputStream stream(wire.data(), wire.size());
    Poco::Net::HTTPResponse response;
    response.read(stream);

    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    request.setHost("localhost");
    Poco::Net::HTTPCredentials credentials;
    credentials.authenticate(request, response);
  } catch (const std::exception&) {
  }

  // Preserve the reference target's unmodified bytes-to-API mapping for
  // the recorded input.
  try {
    Poco::MemoryInputStream stream(
        reinterpret_cast<const char*>(data), size);
    Poco::Net::HTTPResponse response;
    response.read(stream);

    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Poco::Net::HTTPRequest::HOST));

    Poco::Net::HTTPCredentials credentials;
    credentials.authenticate(request, response);
    credentials.updateAuthInfo(request);
    credentials.proxyAuthenticate(request, response);
    credentials.updateProxyAuthInfo(request);
  } catch (const std::exception&) {
  }

  return 0;
}