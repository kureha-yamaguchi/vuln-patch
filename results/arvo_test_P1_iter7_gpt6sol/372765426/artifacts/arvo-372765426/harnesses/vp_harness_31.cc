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

namespace {

uint32_t read32(const uint8_t* p) {
  return uint32_t(p[0]) | (uint32_t(p[1]) << 8) |
         (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

void put16(std::string& s, size_t at, uint16_t value) {
  s[at] = static_cast<char>(value);
  s[at + 1] = static_cast<char>(value >> 8);
}

void put32(std::string& s, size_t at, uint32_t value) {
  for (unsigned i = 0; i < 4; ++i)
    s[at + i] = static_cast<char>(value >> (8 * i));
}

std::string base64(const std::string& bytes) {
  static const char alphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string result;
  result.reserve(((bytes.size() + 2) / 3) * 4);

  for (size_t i = 0; i < bytes.size(); i += 3) {
    const unsigned a = static_cast<unsigned char>(bytes[i]);
    const unsigned b = i + 1 < bytes.size()
                           ? static_cast<unsigned char>(bytes[i + 1])
                           : 0;
    const unsigned c = i + 2 < bytes.size()
                           ? static_cast<unsigned char>(bytes[i + 2])
                           : 0;
    result += alphabet[a >> 2];
    result += alphabet[((a & 3) << 4) | (b >> 4)];
    result += i + 1 < bytes.size()
                  ? alphabet[((b & 15) << 2) | (c >> 6)]
                  : '=';
    result += i + 2 < bytes.size() ? alphabet[c & 63] : '=';
  }
  return result;
}

// The target is always a valid, in-buffer UTF-16LE string. Only the
// separate target-info descriptor is varied between calls.
std::string challenge(uint8_t targetByte, uint32_t infoOffset,
                      uint32_t infoLength, bool validInfo,
                      const uint8_t* data, size_t size) {
  std::string message(56, '\0');
  message.replace(0, 8, "NTLMSSP\0", 8);
  put32(message, 8, 2);

  put16(message, 12, 2);
  put16(message, 14, 2);
  put32(message, 16, 48);

  // Unicode, request target, NTLM, extended session security, target info.
  put32(message, 20, 0x00880205);
  for (unsigned i = 0; i < 8; ++i)
    message[24 + i] = static_cast<char>(data[i % size]);

  put16(message, 40, static_cast<uint16_t>(infoLength));
  put16(message, 42, static_cast<uint16_t>(infoLength));
  put32(message, 44, infoOffset);

  message[48] = static_cast<char>('A' + targetByte % 26);
  message[49] = '\0';

  if (validInfo) {
    for (unsigned i = 0; i < 4; ++i)
      message[52 + i] = static_cast<char>(data[(8 + i) % size]);
  }
  return message;
}

void authenticateChallenge(const std::string& message) {
  const std::string wire =
      "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM " +
      base64(message) + "\r\n\r\n";
  Poco::MemoryInputStream stream(wire.data(), wire.size());
  Poco::Net::HTTPResponse response;
  response.read(stream);

  Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
  request.setHost("fuzz.local");
  Poco::Net::HTTPCredentials credentials;
  credentials.authenticate(request, response);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 8 || size > 4096) return 0;

  const uint8_t targetByte = data[0];

  // First complete a valid NTLMv2 exchange using bytes from this input.
  // This reaches the password-hash, NTLMv2-hash, and authenticate-message
  // formatting paths before any malformed descriptor can stop execution.
  try {
    authenticateChallenge(challenge(targetByte, 52, 4, true, data, size));
  } catch (const std::exception&) {
  }

  // Independent, unrestricted 32-bit descriptor fields.
  try {
    authenticateChallenge(
        challenge(targetByte, read32(data), read32(data + 4), false,
                  data, size));
  } catch (const std::exception&) {
  }

  // A second target-info descriptor deliberately makes the unchecked
  // 32-bit offset-plus-length sum wrap to zero. Its nonzero length is
  // input-controlled; neither the target descriptor nor its UTF-16 bytes
  // are out of bounds.
  if (size > 8 && data[8] != 0) {
    const uint32_t length = data[8];
    try {
      authenticateChallenge(
          challenge(targetByte, uint32_t(0) - length, length, false,
                    data, size));
    } catch (const std::exception&) {
    }
  }

  // Preserve the reference target's raw bytes-to-HTTPResponse mapping for
  // the recorded PoC, after exercising the distinct NTLMv2 route above.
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