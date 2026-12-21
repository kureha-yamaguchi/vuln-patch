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

// Encode the in-memory challenge for the HTTP header; the NTLM parser itself
// is always invoked through Poco's public HTTP authentication API.
std::string base64(const std::vector<unsigned char>& bytes) {
  static const char alphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string result;
  result.reserve(((bytes.size() + 2) / 3) * 4);
  for (std::size_t i = 0; i < bytes.size(); i += 3) {
    const std::uint32_t a = bytes[i];
    const std::uint32_t b = i + 1 < bytes.size() ? bytes[i + 1] : 0;
    const std::uint32_t c = i + 2 < bytes.size() ? bytes[i + 2] : 0;
    result += alphabet[a >> 2];
    result += alphabet[((a & 3) << 4) | (b >> 4)];
    result += i + 1 < bytes.size()
                  ? alphabet[((b & 15) << 2) | (c >> 6)]
                  : '=';
    result += i + 2 < bytes.size() ? alphabet[c & 63] : '=';
  }
  return result;
}

void authenticateChallenge(Poco::Net::HTTPNTLMCredentials& credentials,
                           const std::vector<unsigned char>& challenge) {
  const std::string wire =
      "HTTP/1.1 401 Unauthorized\r\n"
      "Host: fuzz.test\r\n"
      "WWW-Authenticate: NTLM " +
      base64(challenge) + "\r\n\r\n";

  Poco::MemoryInputStream stream(wire.data(), wire.size());
  Poco::Net::HTTPResponse response;
  response.read(stream);

  Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
  request.setHost("fuzz.test");
  credentials.authenticate(request, response);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 12 || size > 4096) return 0;

  Poco::Net::HTTPNTLMCredentials credentials;
  credentials.setUsername("fuzzuser");
  credentials.setPassword("fuzzpassword");

  // First exercise the complete Type 2 -> NTLMv2 authentication path with
  // bounded descriptors and a fuzz-controlled UTF-16 target. This runs before
  // the recorded PoC can fault, reaching the NTLMv2 hash and response paths.
  std::vector<unsigned char> challenge(54, 0);
  const unsigned char signature[] = {'N', 'T', 'L', 'M', 'S', 'S', 'P', 0};
  for (unsigned i = 0; i < 8; ++i) challenge[i] = signature[i];
  put32(challenge, 8, 2);           // Type 2
  put16(challenge, 12, 2);          // Target length
  put16(challenge, 14, 2);          // Target maximum length
  put32(challenge, 16, 48);         // Target offset
  put32(challenge, 20, 0x00080005); // Unicode, target, NTLM2 key
  for (unsigned i = 0; i < 8; ++i) challenge[24 + i] = data[i];
  put16(challenge, 40, 4);          // Target-info length
  put16(challenge, 42, 4);
  put32(challenge, 44, 50);         // Target-info offset
  challenge[48] = data[0];
  challenge[49] = data[1];
  // Bytes 50..53 are the target-info terminator.

  try {
    authenticateChallenge(credentials, challenge);
  } catch (const std::exception&) {
  }

  // Independently vary each descriptor's full offset and length range.
  // Neither offset is constrained to fit the decoded message.
  const std::uint16_t length =
      static_cast<std::uint16_t>(data[0] | (std::uint16_t(data[1]) << 8));
  const std::uint32_t offset =
      std::uint32_t(data[2]) | (std::uint32_t(data[3]) << 8) |
      (std::uint32_t(data[4]) << 16) | (std::uint32_t(data[5]) << 24);

  std::vector<unsigned char> altered = challenge;
  put16(altered, 12, length);
  put16(altered, 14, length);
  put32(altered, 16, offset);
  try {
    authenticateChallenge(credentials, altered);
  } catch (const std::exception&) {
  }

  altered = challenge;
  put16(altered, 40,
        static_cast<std::uint16_t>(data[6] | (std::uint16_t(data[7]) << 8)));
  put16(altered, 42,
        static_cast<std::uint16_t>(data[6] | (std::uint16_t(data[7]) << 8)));
  put32(altered, 44,
        std::uint32_t(data[8]) | (std::uint32_t(data[9]) << 8) |
        (std::uint32_t(data[10]) << 16) | (std::uint32_t(data[11]) << 24));
  try {
    authenticateChallenge(credentials, altered);
  } catch (const std::exception&) {
  }

  // Preserve the reference harness's exact bytes-to-HTTPResponse mapping for
  // the recorded seed, but enter through HTTPNTLMCredentials directly.
  try {
    Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
    Poco::Net::HTTPResponse response;
    response.read(stream);

    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Poco::Net::HTTPRequest::HOST));
    credentials.authenticate(request, response);
  } catch (const std::exception&) {
  }

  return 0;
}