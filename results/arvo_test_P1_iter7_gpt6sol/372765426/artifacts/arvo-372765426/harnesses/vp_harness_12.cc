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

uint32_t read32(const uint8_t* data, size_t size, size_t pos) {
  uint32_t value = 0;
  for (size_t i = 0; i < 4; ++i)
    if (pos + i < size) value |= uint32_t(data[pos + i]) << (8 * i);
  return value;
}

void put16(std::vector<uint8_t>& out, size_t pos, uint32_t value) {
  out[pos] = static_cast<uint8_t>(value);
  out[pos + 1] = static_cast<uint8_t>(value >> 8);
}

void put32(std::vector<uint8_t>& out, size_t pos, uint32_t value) {
  for (size_t i = 0; i < 4; ++i)
    out[pos + i] = static_cast<uint8_t>(value >> (8 * i));
}

// Encode only the synthesized protocol container. The recorded input is
// passed unchanged to HTTPResponse::read.
std::string base64(const std::vector<uint8_t>& bytes) {
  static const char alphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string result;
  result.reserve(((bytes.size() + 2) / 3) * 4);
  for (size_t i = 0; i < bytes.size(); i += 3) {
    const uint32_t word = (uint32_t(bytes[i]) << 16) |
                          (i + 1 < bytes.size() ? uint32_t(bytes[i + 1]) << 8 : 0) |
                          (i + 2 < bytes.size() ? uint32_t(bytes[i + 2]) : 0);
    result += alphabet[(word >> 18) & 63];
    result += alphabet[(word >> 12) & 63];
    result += i + 1 < bytes.size() ? alphabet[(word >> 6) & 63] : '=';
    result += i + 2 < bytes.size() ? alphabet[word & 63] : '=';
  }
  return result;
}

std::string synthesizedChallenge(const uint8_t* data, size_t size) {
  // NTLMSSP Type 2, with a complete fixed-size header. Neither the target
  // descriptor's length nor its 32-bit offset is bounded or normalized.
  std::vector<uint8_t> message(48, 0);
  const char signature[] = "NTLMSSP";
  for (size_t i = 0; i < 7; ++i)
    message[i] = static_cast<uint8_t>(signature[i]);
  put32(message, 8, 2);
  put16(message, 12, read32(data, size, 0));
  put16(message, 14, read32(data, size, 0) >> 16);
  put32(message, 16, read32(data, size, 4));

  // Require the Type 2 target-info layout and NTLMv2, but leave the Unicode
  // selection bit controlled by the input.
  put32(message, 20, read32(data, size, 8) | 0x00080004u);
  for (size_t i = 0; i < 8; ++i)
    if (12 + i < size) message[24 + i] = data[12 + i];

  // An empty, initialized target-info descriptor isolates the target span.
  const size_t payloadEnd = size < 532 ? size : 532;
  if (payloadEnd > 20)
    message.insert(message.end(), data + 20, data + payloadEnd);
  return base64(message);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  Poco::Net::HTTPResponse response;
  bool parsed = false;
  std::string header;

  try {
    Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
    response.read(stream);
    parsed = true;
    auto it = response.find("WWW-Authenticate");
    if (it != response.end()) header = it->second;
  } catch (const std::exception&) {
  }

  // Exercise the negotiate-message route before the recorded challenge can
  // crash. The parsed header supplies the domain converted by that route.
  try {
    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    if (parsed) request.setHost(response.get(Poco::Net::HTTPRequest::HOST));
    Poco::Net::HTTPNTLMCredentials credentials;
    credentials.setUsername((header.empty() ? std::string("D")
                                            : header.substr(0, 16)) + "\\user");
    credentials.setPassword("password");
    credentials.authenticate(request, std::string());
  } catch (const std::exception&) {
  }

  // Preserve the PoC's bytes-to-HTTPResponse mapping, but enter NTLM through
  // the direct challenge-parameter overload instead of HTTPCredentials.
  if (header.compare(0, 5, "NTLM ") == 0) {
    try {
      Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
      if (parsed) request.setHost(response.get(Poco::Net::HTTPRequest::HOST));
      Poco::Net::HTTPNTLMCredentials credentials;
      credentials.setUsername("DOMAIN\\user");
      credentials.setPassword("password");
      credentials.authenticate(request, header.substr(5));
    } catch (const std::exception&) {
    }
  }

  // Also explore full-range descriptor mutations inside a valid Type 2
  // container, without requiring mutations to preserve the HTTP grammar.
  try {
    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    Poco::Net::HTTPNTLMCredentials credentials;
    credentials.setUsername("DOMAIN\\user");
    credentials.setPassword("password");
    credentials.authenticate(request, synthesizedChallenge(data, size));
  } catch (const std::exception&) {
  }

  if (parsed) {
    try {
      Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
      request.setHost(response.get(Poco::Net::HTTPRequest::HOST));
      Poco::Net::HTTPCredentials credentials;
      credentials.authenticate(request, response);
    } catch (const std::exception&) {
    }
  }

  return 0;
}