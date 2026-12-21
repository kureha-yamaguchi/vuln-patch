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

void put16(std::vector<unsigned char>& bytes, std::size_t at, uint16_t value)
{
  bytes[at] = static_cast<unsigned char>(value);
  bytes[at + 1] = static_cast<unsigned char>(value >> 8);
}

void put32(std::vector<unsigned char>& bytes, std::size_t at, uint32_t value)
{
  for (unsigned i = 0; i < 4; ++i)
    bytes[at + i] = static_cast<unsigned char>(value >> (8 * i));
}

uint32_t get32(const uint8_t* bytes)
{
  return uint32_t(bytes[0]) |
         (uint32_t(bytes[1]) << 8) |
         (uint32_t(bytes[2]) << 16) |
         (uint32_t(bytes[3]) << 24);
}

std::string encodeBase64(const std::vector<unsigned char>& bytes)
{
  static const char alphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string result;
  result.reserve(((bytes.size() + 2) / 3) * 4);

  for (std::size_t i = 0; i < bytes.size(); i += 3) {
    const uint32_t value = (uint32_t(bytes[i]) << 16) |
                           (i + 1 < bytes.size() ? uint32_t(bytes[i + 1]) << 8 : 0) |
                           (i + 2 < bytes.size() ? uint32_t(bytes[i + 2]) : 0);
    result += alphabet[(value >> 18) & 63];
    result += alphabet[(value >> 12) & 63];
    result += i + 1 < bytes.size() ? alphabet[(value >> 6) & 63] : '=';
    result += i + 2 < bytes.size() ? alphabet[value & 63] : '=';
  }
  return result;
}

std::vector<unsigned char> makeChallenge(const uint8_t* data, std::size_t size,
                                         uint32_t infoOffset, uint32_t infoLength)
{
  // Type 2: fixed header, an in-buffer UTF-16 target, and target-info bytes.
  std::vector<unsigned char> message(54, 0);
  const char signature[] = "NTLMSSP";
  for (unsigned i = 0; i < 7; ++i)
    message[i] = static_cast<unsigned char>(signature[i]);

  put32(message, 8, 2);          // Challenge message.
  put16(message, 12, 2);         // Target length.
  put16(message, 14, 2);         // Target allocation.
  put32(message, 16, 48);        // Target offset.
  put32(message, 20, 0x00880005); // Unicode, target, NTLM2 key, target info.

  for (unsigned i = 0; i < 8; ++i)
    message[24 + i] = data[(10 + i) % size];

  // Bytes 32..39 are reserved. The separate target-info descriptor follows.
  put16(message, 40, static_cast<uint16_t>(infoLength));
  put16(message, 42, static_cast<uint16_t>(infoLength));
  put32(message, 44, infoOffset);

  message[48] = data[9]; // Valid one-code-unit little-endian UTF-16 target.
  message[49] = 0;
  // Bytes 50..53 form a valid empty target-info terminator when selected.
  return message;
}

void authenticateChallenge(const std::vector<unsigned char>& challenge,
                           const std::string& host)
{
  const std::string responseText =
      "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM " +
      encodeBase64(challenge) + "\r\n\r\n";
  Poco::MemoryInputStream stream(responseText.data(), responseText.size());
  Poco::Net::HTTPResponse response;
  response.read(stream);

  Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
  request.setHost(host);
  Poco::Net::HTTPCredentials credentials;
  credentials.authenticate(request, response);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  if (size < 10 || size > 4096) return 0;

  // Preserve the reference harness's raw bytes-to-HTTPResponse mapping.
  Poco::Net::HTTPResponse originalResponse;
  try {
    Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
    originalResponse.read(stream);
  } catch (const std::exception&) {
    return 0;
  }
  const std::string host = originalResponse.get(Poco::Net::HTTPRequest::HOST);

  // First take a *successful* Type 2 path. Unlike the recorded crash, this
  // continues through NTLMv2 hash and authenticate-message construction.
  try {
    authenticateChallenge(makeChallenge(data, size, 50, 4), host);
  } catch (const std::exception&) {
  }

  // Then exercise the independent target-info descriptor. Ordinary inputs
  // supply both full-width fields verbatim; the alternate mode constructs a
  // small wrapped sum so mutations can reach the assignment beyond its check.
  uint32_t offset = get32(data);
  uint32_t length = get32(data + 4);
  if (data[8] & 1) {
    const uint32_t nearEnd = offset & 31u;
    offset = UINT32_MAX - nearEnd;
    length = nearEnd + 1u + (length & 15u);
  }
  try {
    authenticateChallenge(makeChallenge(data, size, offset, length), host);
  } catch (const std::exception&) {
  }

  // Anchor: the recorded PoC still reaches the original API with the same
  // parsed response, request setup, and call order as the reference target.
  try {
    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(originalResponse.get(Poco::Net::HTTPRequest::HOST));

    Poco::Net::HTTPCredentials credentials;
    credentials.authenticate(request, originalResponse);
    credentials.updateAuthInfo(request);
    credentials.proxyAuthenticate(request, originalResponse);
    credentials.updateProxyAuthInfo(request);
  } catch (const std::exception&) {
  }

  return 0;
}