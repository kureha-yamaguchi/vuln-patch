#include "Poco/MemoryStream.h"
#include "Poco/Net/EscapeHTMLStream.h"
#include "Poco/Net/HTMLForm.h"
#include "Poco/Net/HTTPCredentials.h"
#include "Poco/Net/HTTPRequest.h"
#include "Poco/Net/HTTPResponse.h"
#include "Poco/Net/OAuth10Credentials.h"
#include "Poco/Net/OAuth20Credentials.h"
#include "Poco/NullStream.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <string>
#include <vector>

namespace {

void put16(std::vector<uint8_t>& bytes, size_t pos, uint16_t value) {
  bytes[pos] = static_cast<uint8_t>(value);
  bytes[pos + 1] = static_cast<uint8_t>(value >> 8);
}

void put32(std::vector<uint8_t>& bytes, size_t pos, uint32_t value) {
  for (unsigned i = 0; i < 4; ++i)
    bytes[pos + i] = static_cast<uint8_t>(value >> (8 * i));
}

uint32_t get32(const uint8_t* bytes) {
  return uint32_t(bytes[0]) | (uint32_t(bytes[1]) << 8) |
         (uint32_t(bytes[2]) << 16) | (uint32_t(bytes[3]) << 24);
}

std::string base64(const std::vector<uint8_t>& bytes) {
  static const char alphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string result;
  result.reserve(((bytes.size() + 2) / 3) * 4);
  for (size_t i = 0; i < bytes.size(); i += 3) {
    const uint32_t triple =
        (uint32_t(bytes[i]) << 16) |
        (i + 1 < bytes.size() ? uint32_t(bytes[i + 1]) << 8 : 0) |
        (i + 2 < bytes.size() ? uint32_t(bytes[i + 2]) : 0);
    result += alphabet[(triple >> 18) & 63];
    result += alphabet[(triple >> 12) & 63];
    result += i + 1 < bytes.size() ? alphabet[(triple >> 6) & 63] : '=';
    result += i + 2 < bytes.size() ? alphabet[triple & 63] : '=';
  }
  return result;
}

std::string hexPrefix(const uint8_t* data, size_t size) {
  static const char digits[] = "0123456789abcdef";
  std::string result;
  for (size_t i = 0; i < std::min(size, size_t(24)); ++i) {
    result += digits[data[i] >> 4];
    result += digits[data[i] & 15];
  }
  return result;
}

template <class F>
void catchExceptions(const F& func) {
  try {
    func();
  } catch (const std::exception&) {
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  Poco::Net::HTTPResponse response;
  bool parsed = false;

  // Preserve the reference target's direct mapping of the entire input into
  // HTTPResponse::read, including for the recorded PoC.
  catchExceptions([&] {
    Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
    response.read(stream);
    parsed = true;
  });

  Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
  if (parsed) {
    catchExceptions(
        [&] { request.setHost(response.get(Poco::Net::HTTPRequest::HOST)); });
  }

  Poco::Net::HTTPNTLMCredentials ntlm;
  ntlm.setUsername("D" + hexPrefix(data, size) + "\\user");
  ntlm.setPassword("password");

  // Exercise the distinct negotiate-message route first. Its domain is
  // derived from this input, so formatNegotiateMessage processes fuzz data
  // even when the recorded challenge crashes later.
  catchExceptions([&] { ntlm.authenticate(request, std::string()); });

  // Build a well-formed Type 2 challenge to reach authentication-message
  // generation before testing malformed descriptors.
  const size_t payloadSize = std::min(size, size_t(256));
  std::vector<uint8_t> challenge(48 + payloadSize, 0);
  const char signature[] = "NTLMSSP";
  for (size_t i = 0; i < 7; ++i)
    challenge[i] = static_cast<uint8_t>(signature[i]);
  put32(challenge, 8, 2);
  put16(challenge, 12, size >= 2 ? 2 : 0);
  put16(challenge, 14, 0);
  put32(challenge, 16, 48);
  // NTLMv2 key and target flags; the Unicode bit remains input-controlled.
  put32(challenge, 20, 0x00080004u | (size ? (data[0] & 1u) : 0u));
  for (size_t i = 0; i < 8 && i < size; ++i)
    challenge[24 + i] = data[i];
  // Empty, in-bounds target-info descriptor.
  put16(challenge, 40, 0);
  put16(challenge, 42, 0);
  put32(challenge, 44, 48);
  for (size_t i = 0; i < payloadSize; ++i)
    challenge[48 + i] = data[i];

  catchExceptions([&] { ntlm.authenticate(request, base64(challenge)); });

  // Keep the complete 32-bit target offset and 16-bit length fuzz-controlled:
  // in particular, do not clamp a wrapping offset-plus-length to the buffer.
  if (size >= 12) {
    put16(challenge, 12, uint16_t(data[4]) | (uint16_t(data[5]) << 8));
    put16(challenge, 14, uint16_t(data[6]) | (uint16_t(data[7]) << 8));
    put32(challenge, 16, get32(data));
    put32(challenge, 20, get32(data + 8) | 0x00080004u);
    catchExceptions([&] { ntlm.authenticate(request, base64(challenge)); });
  }

  // Finally, pass the PoC's original header token unchanged to the direct
  // challenge-parameter API, then retain the original response-based route.
  if (parsed) {
    auto header = response.find("WWW-Authenticate");
    if (header != response.end() && header->second.size() >= 5) {
      const std::string token = header->second.substr(5);
      catchExceptions([&] { ntlm.authenticate(request, token); });
    }

    catchExceptions([&] {
      Poco::Net::HTTPCredentials credentials;
      credentials.authenticate(request, response);
    });
  }

  return 0;
}