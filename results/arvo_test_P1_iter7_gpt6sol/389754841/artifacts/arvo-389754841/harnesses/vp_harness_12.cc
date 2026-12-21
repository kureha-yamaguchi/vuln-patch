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

void put16(std::vector<unsigned char>& bytes, std::size_t at, uint16_t value) {
  bytes[at] = static_cast<unsigned char>(value);
  bytes[at + 1] = static_cast<unsigned char>(value >> 8);
}

void put32(std::vector<unsigned char>& bytes, std::size_t at, uint32_t value) {
  for (unsigned i = 0; i != 4; ++i)
    bytes[at + i] = static_cast<unsigned char>(value >> (8 * i));
}

std::string base64(const std::vector<unsigned char>& bytes) {
  static const char alphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string result;
  result.reserve(((bytes.size() + 2) / 3) * 4);
  for (std::size_t i = 0; i < bytes.size(); i += 3) {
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

void authenticateChallenge(const std::vector<unsigned char>& challenge) {
  const std::string wire =
      "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM " +
      base64(challenge) + "\r\nHost: localhost\r\n\r\n";

  Poco::MemoryInputStream stream(wire.data(), wire.size());
  Poco::Net::HTTPResponse response;
  response.read(stream);

  Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
  request.setHost(response.get(Poco::Net::HTTPRequest::HOST));
  Poco::Net::HTTPCredentials credentials;
  credentials.authenticate(request, response);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 6) return 0;

  // Type-2 header, followed by an in-bounds UTF-16LE target name and
  // fuzz-controlled target-info bytes.
  const std::size_t payloadSize = std::min<std::size_t>(size - 6, 256);
  std::vector<unsigned char> challenge(50 + payloadSize, 0);
  const unsigned char signature[] = {'N', 'T', 'L', 'M', 'S', 'S', 'P', 0};
  std::copy(signature, signature + 8, challenge.begin());
  put32(challenge, 8, 2);
  put16(challenge, 12, 2);
  put16(challenge, 14, 2);
  put32(challenge, 16, 48);
  put32(challenge, 20, 0x00880005);  // Unicode, target, NTLM2 key, target info.
  for (std::size_t i = 0; i < 8 && i < size; ++i)
    challenge[24 + i] = data[i];
  challenge[48] = 'A';
  challenge[49] = 0;
  std::copy(data + 6, data + 6 + payloadSize, challenge.begin() + 50);

  // First take the Unicode branch with a valid descriptor. The fuzzed bytes
  // still supply the server challenge and target-info contents.
  put16(challenge, 40, static_cast<uint16_t>(payloadSize));
  put16(challenge, 42, static_cast<uint16_t>(payloadSize));
  put32(challenge, 44, 50);
  try {
    authenticateChallenge(challenge);
  } catch (const std::exception&) {
  }

  // Now leave both target-info range fields wholly controlled by the input.
  // In particular, do not clamp an offset whose addition to the length wraps.
  const uint16_t infoLength = uint16_t(data[0]) | (uint16_t(data[1]) << 8);
  const uint32_t infoOffset =
      uint32_t(data[2]) | (uint32_t(data[3]) << 8) |
      (uint32_t(data[4]) << 16) | (uint32_t(data[5]) << 24);
  put16(challenge, 40, infoLength);
  put16(challenge, 42, infoLength);
  put32(challenge, 44, infoOffset);
  try {
    authenticateChallenge(challenge);
  } catch (const std::exception&) {
  }

  // Preserve the reference target's unmodified bytes-to-HTTPResponse mapping
  // so the recorded PoC remains an effective seed.
  try {
    Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
    Poco::Net::HTTPResponse response;
    response.read(stream);

    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Poco::Net::HTTPRequest::HOST));

    Poco::Net::HTTPCredentials credentials;
    credentials.authenticate(request, response);
  } catch (const std::exception&) {
  }

  return 0;
}