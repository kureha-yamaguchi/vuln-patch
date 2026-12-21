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

namespace {

void put16(std::vector<uint8_t>& bytes, size_t at, uint16_t value) {
  bytes[at] = static_cast<uint8_t>(value);
  bytes[at + 1] = static_cast<uint8_t>(value >> 8);
}

void put32(std::vector<uint8_t>& bytes, size_t at, uint32_t value) {
  for (size_t i = 0; i < 4; ++i)
    bytes[at + i] = static_cast<uint8_t>(value >> (8 * i));
}

// Encode only the constructed Type-2 container; the original fuzz input is
// passed unchanged to HTTPResponse::read below.
std::string base64(const std::vector<uint8_t>& bytes) {
  static constexpr char alphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string result;
  result.reserve(((bytes.size() + 2) / 3) * 4);

  for (size_t i = 0; i < bytes.size(); i += 3) {
    const uint32_t value =
        (uint32_t(bytes[i]) << 16) |
        (i + 1 < bytes.size() ? uint32_t(bytes[i + 1]) << 8 : 0) |
        (i + 2 < bytes.size() ? uint32_t(bytes[i + 2]) : 0);
    result += alphabet[(value >> 18) & 63];
    result += alphabet[(value >> 12) & 63];
    result += i + 1 < bytes.size() ? alphabet[(value >> 6) & 63] : '=';
    result += i + 2 < bytes.size() ? alphabet[value & 63] : '=';
  }
  return result;
}

void authenticateConstructed(const std::vector<uint8_t>& challenge) {
  const std::string wire =
      "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM " +
      base64(challenge) + "\r\n\r\n";

  try {
    Poco::MemoryInputStream stream(wire.data(), wire.size());
    Poco::Net::HTTPResponse response;
    response.read(stream);

    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    request.setHost("localhost");
    Poco::Net::HTTPCredentials credentials;
    credentials.authenticate(request, response);
  } catch (const std::exception&) {
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 8 || size > 4096) return 0;

  // Type-2 fixed header: negotiated Unicode target, target information, and
  // NTLM2 key. The two-byte UTF-16LE target is always inside this container.
  std::vector<uint8_t> challenge(54, 0);
  const char signature[] = "NTLMSSP";
  for (size_t i = 0; i < 7; ++i)
    challenge[i] = static_cast<uint8_t>(signature[i]);
  put32(challenge, 8, 2);
  put16(challenge, 12, 2);
  put16(challenge, 14, 2);
  put32(challenge, 16, 48);
  put32(challenge, 20, 0x00880005);
  for (size_t i = 0; i < 8; ++i)
    challenge[24 + i] = data[i % size];
  challenge[48] = data[6] & 0x7f;
  challenge[49] = 0;
  // Bytes 50–53 are an in-bounds target-info terminator.
  const size_t payloadEnd = size < 520 ? size : 520;
  challenge.insert(challenge.end(), data + 8, data + payloadEnd);

  // First take the Unicode decoding path with a valid target-info descriptor.
  // The target name and challenge still depend on this fuzz input.
  put16(challenge, 40, 4);
  put16(challenge, 42, 4);
  put32(challenge, 44, 50);
  authenticateConstructed(challenge);

  // Then test the separate target-info range check. Both descriptor fields
  // come directly from fuzz bytes, including offsets whose 32-bit sum with
  // the length wraps around.
  const uint16_t infoLength =
      uint16_t(data[0]) | (uint16_t(data[1]) << 8);
  const uint32_t infoOffset =
      uint32_t(data[2]) | (uint32_t(data[3]) << 8) |
      (uint32_t(data[4]) << 16) | (uint32_t(data[5]) << 24);
  put16(challenge, 40, infoLength);
  put16(challenge, 42, infoLength);
  put32(challenge, 44, infoOffset);
  authenticateConstructed(challenge);

  // Preserve the reference harness's bytes-to-API mapping for the recorded
  // PoC: HTTPResponse::read receives the original (data, size) unchanged.
  try {
    Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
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