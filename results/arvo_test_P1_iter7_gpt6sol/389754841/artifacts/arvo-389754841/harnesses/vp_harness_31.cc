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

void put16(std::vector<unsigned char>& bytes, std::size_t pos,
           std::uint16_t value) {
  bytes[pos] = static_cast<unsigned char>(value);
  bytes[pos + 1] = static_cast<unsigned char>(value >> 8);
}

void put32(std::vector<unsigned char>& bytes, std::size_t pos,
           std::uint32_t value) {
  for (unsigned i = 0; i != 4; ++i)
    bytes[pos + i] = static_cast<unsigned char>(value >> (8 * i));
}

std::uint32_t get32(const unsigned char* bytes) {
  return std::uint32_t(bytes[0]) |
         (std::uint32_t(bytes[1]) << 8) |
         (std::uint32_t(bytes[2]) << 16) |
         (std::uint32_t(bytes[3]) << 24);
}

// Exercise the actual HTTP challenge path, not a local NTLM decoder.
void authenticateChallenge(const std::vector<unsigned char>& challenge) {
  const std::string token = Poco::Net::NTLMCredentials::toBase64(challenge);
  const std::string wire =
      "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM " + token +
      "\r\n\r\n";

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
  if (size < 6 || size > 65536) return 0;

  // A valid Type-2 challenge takes the Unicode-target path all the way
  // through NTLMv2 authentication before the malformed variant is tried.
  std::vector<unsigned char> challenge(58, 0);
  const char signature[] = "NTLMSSP";
  for (unsigned i = 0; i != 7; ++i)
    challenge[i] = static_cast<unsigned char>(signature[i]);
  put32(challenge, 8, 2);            // Type 2
  put16(challenge, 12, 2);           // UTF-16LE target length
  put16(challenge, 14, 2);           // target allocation length
  put32(challenge, 16, 56);          // in-bounds target
  put32(challenge, 20, 0x00880005);  // Unicode, target, target-info, NTLM2
  for (unsigned i = 0; i != 8; ++i)
    challenge[24 + i] = data[(i + 2) % size];
  put32(challenge, 44, 58);          // empty target-info buffer
  challenge[56] = data[0];
  challenge[57] = 0;
  authenticateChallenge(challenge);

  // All six descriptor bytes remain fuzz-controlled. If the input is an
  // HTTP NTLM challenge, also use its decoded descriptor as a starting
  // point: this lets the recorded HTTP PoC seed the sibling descriptor.
  std::uint32_t infoOffset = get32(data);
  std::uint16_t infoLength =
      std::uint16_t(data[4]) | (std::uint16_t(data[5]) << 8);
  try {
    Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
    Poco::Net::HTTPResponse response;
    response.read(stream);
    const auto header = response.find("WWW-Authenticate");
    if (header != response.end()) {
      const std::string& value = header->second;
      if (value.compare(0, 5, "NTLM ") == 0) {
        const std::vector<unsigned char> decoded =
            Poco::Net::NTLMCredentials::fromBase64(value.substr(5));
        if (decoded.size() >= 20) {
          infoLength = std::uint16_t(decoded[12]) |
                       (std::uint16_t(decoded[13]) << 8);
          infoOffset = get32(decoded.data() + 16);
        }
      }
    }
  } catch (const std::exception&) {
  }

  // Unlike the PoC's malformed target descriptor, this target is in bounds
  // and takes the Unicode decoding branch. Only the separate target-info
  // range can wrap past the end of the challenge.
  put16(challenge, 40, infoLength);
  put16(challenge, 42, infoLength);
  put32(challenge, 44, infoOffset);
  authenticateChallenge(challenge);

  // Preserve the reference harness's original bytes-to-response mapping.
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