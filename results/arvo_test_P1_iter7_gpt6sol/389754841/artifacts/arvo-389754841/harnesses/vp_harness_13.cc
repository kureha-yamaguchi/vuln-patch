#include "Poco/MemoryStream.h"
#include "Poco/Net/EscapeHTMLStream.h"
#include "Poco/Net/HTMLForm.h"
#include "Poco/Net/HTTPCredentials.h"
#include "Poco/Net/HTTPRequest.h"
#include "Poco/Net/HTTPResponse.h"
#include "Poco/Net/OAuth10Credentials.h"
#include "Poco/Net/OAuth20Credentials.h"
#include "Poco/NullStream.h"

#include "Poco/Net/NTLMCredentials.h"

#include <cstddef>
#include <cstdint>
#include <exception>
#include <string>
#include <vector>

namespace {

std::uint16_t read16(const std::uint8_t* p) {
  return static_cast<std::uint16_t>(p[0]) |
         (static_cast<std::uint16_t>(p[1]) << 8);
}

std::uint32_t read32(const std::uint8_t* p) {
  return static_cast<std::uint32_t>(p[0]) |
         (static_cast<std::uint32_t>(p[1]) << 8) |
         (static_cast<std::uint32_t>(p[2]) << 16) |
         (static_cast<std::uint32_t>(p[3]) << 24);
}

void write16(std::vector<unsigned char>& p, std::size_t at,
             std::uint16_t value) {
  p[at] = static_cast<unsigned char>(value);
  p[at + 1] = static_cast<unsigned char>(value >> 8);
}

void write32(std::vector<unsigned char>& p, std::size_t at,
             std::uint32_t value) {
  for (unsigned i = 0; i != 4; ++i)
    p[at + i] = static_cast<unsigned char>(value >> (8 * i));
}

void authenticateChallenge(const std::vector<unsigned char>& challenge,
                           Poco::Net::HTTPCredentials& credentials,
                           Poco::Net::HTTPRequest& request) {
  const std::string wire =
      "HTTP/1.1 401 Unauthorized\r\n"
      "WWW-Authenticate: NTLM " +
      Poco::Net::NTLMCredentials::toBase64(challenge) +
      "\r\nHost: fuzz\r\n\r\n";

  Poco::MemoryInputStream stream(wire.data(), wire.size());
  Poco::Net::HTTPResponse response;
  response.read(stream);
  credentials.authenticate(request, response);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 6) return 0;

  // Preserve the seed's response parsing. When it contains a Type-2 token,
  // move its fuzz-controlled target descriptor to the target-info descriptor.
  // Otherwise, use six raw fuzz bytes; neither descriptor field is clamped.
  std::uint16_t infoLength = read16(data);
  std::uint32_t infoOffset = read32(data + 2);
  try {
    Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
    Poco::Net::HTTPResponse response;
    response.read(stream);
    auto it = response.find("WWW-Authenticate");
    if (it != response.end() && it->second.size() > 5) {
      const auto decoded =
          Poco::Net::NTLMCredentials::fromBase64(it->second.substr(5));
      if (decoded.size() >= 20) {
        infoLength = read16(decoded.data() + 12);
        infoOffset = read32(decoded.data() + 16);
      }
    }
  } catch (const std::exception&) {
  }

  const std::size_t payloadSize = size < 32 ? size : 32;
  std::vector<unsigned char> challenge(54 + payloadSize, 0);
  const unsigned char signature[] = {'N', 'T', 'L', 'M', 'S', 'S', 'P', 0};
  for (std::size_t i = 0; i != sizeof(signature); ++i)
    challenge[i] = signature[i];

  write32(challenge, 8, 2);    // Type-2 challenge.
  write16(challenge, 12, 2);   // In-bounds UTF-16LE target name.
  write16(challenge, 14, 2);
  write32(challenge, 16, 48);
  const std::uint32_t flags =
      Poco::Net::NTLMCredentials::NTLM_FLAG_NEGOTIATE_UNICODE |
      Poco::Net::NTLMCredentials::NTLM_FLAG_NEGOTIATE_TARGET |
      Poco::Net::NTLMCredentials::NTLM_FLAG_NEGOTIATE_NTLM2_KEY;
  write32(challenge, 20, flags);
  for (std::size_t i = 0; i != 8; ++i)
    challenge[24 + i] = data[i % size];

  challenge[48] = static_cast<unsigned char>('A' + (data[0] & 15));
  challenge[49] = 0;
  for (std::size_t i = 0; i != payloadSize; ++i)
    challenge[54 + i] = data[i];

  // First complete the Unicode challenge with an in-bounds target-info
  // range. This drives NTLMv2 response creation before testing the malformed
  // descriptor, rather than merely repeating the original crashing call.
  write16(challenge, 40, static_cast<std::uint16_t>(4 + payloadSize));
  write16(challenge, 42, static_cast<std::uint16_t>(4 + payloadSize));
  write32(challenge, 44, 50);

  Poco::Net::HTTPCredentials credentials;
  Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
  request.setHost("fuzz");
  try {
    authenticateChallenge(challenge, credentials, request);
  } catch (const std::exception&) {
  }

  // Keep the Unicode target valid; only the independently checked
  // target-info length and offset now come from the fuzz input.
  write16(challenge, 40, infoLength);
  write16(challenge, 42, infoLength);
  write32(challenge, 44, infoOffset);
  try {
    authenticateChallenge(challenge, credentials, request);
  } catch (const std::exception&) {
  }

  // Retain the reference harness's unmodified bytes-to-HTTPResponse mapping
  // for the recorded PoC.
  try {
    Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
    Poco::Net::HTTPResponse response;
    response.read(stream);

    Poco::Net::HTTPRequest original(Poco::Net::HTTPRequest::HTTP_GET, "/");
    original.setHost(response.get(Poco::Net::HTTPRequest::HOST));
    Poco::Net::HTTPCredentials originalCredentials;
    originalCredentials.authenticate(original, response);
  } catch (const std::exception&) {
  }

  return 0;
}