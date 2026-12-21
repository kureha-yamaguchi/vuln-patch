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

std::uint16_t read16(const unsigned char* p) {
  return static_cast<std::uint16_t>(p[0]) |
         (static_cast<std::uint16_t>(p[1]) << 8);
}

std::uint32_t read32(const unsigned char* p) {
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

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 6 || size > 4096) return 0;

  // Build a complete Type 2 message. Its target is valid UTF-16; the
  // independently controlled target-info descriptor is the span under test.
  try {
    std::string header;
    try {
      Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
      Poco::Net::HTTPResponse response;
      response.read(stream);
      header = response.get("WWW-Authenticate");
    } catch (const std::exception&) {
    }

    std::uint32_t infoOffset = read32(data);
    std::uint16_t infoLength = read16(data + 4);

    if (header.compare(0, 5, "NTLM ") == 0) {
      const std::vector<unsigned char> decoded =
          Poco::Net::NTLMCredentials::fromBase64(header.substr(5));
      if (decoded.size() >= 20) {
        // Reuse the seed's decoded descriptor values, but place them in the
        // separate target-info descriptor rather than the target descriptor.
        infoLength = read16(decoded.data() + 12);
        infoOffset = read32(decoded.data() + 16);
      }
    }

    const std::string password =
        header.empty()
            ? std::string(reinterpret_cast<const char*>(data), size)
            : header;
    const std::vector<unsigned char> hash =
        Poco::Net::NTLMCredentials::createPasswordHash(password);

    if (hash.size() >= 9) {
      std::vector<unsigned char> message(50, 0);
      const unsigned char signature[] = {'N', 'T', 'L', 'M',
                                         'S', 'S', 'P', 0};
      for (unsigned i = 0; i != 8; ++i) message[i] = signature[i];

      write32(message, 8, 2);           // Type 2 challenge
      write16(message, 12, 2);          // Target length
      write16(message, 14, 2);          // Target allocated length
      write32(message, 16, 48);         // Valid target offset
      write32(message, 20, 0x00880005); // Unicode, target, NTLMv2, target info

      for (unsigned i = 0; i != 8; ++i) message[24 + i] = hash[i];
      // Bytes 32–39 are the reserved field.
      write16(message, 40, infoLength);
      write16(message, 42, infoLength);
      write32(message, 44, infoOffset);

      message[48] = static_cast<unsigned char>('A' + hash[8] % 26);
      message[49] = 0;

      const std::string encoded =
          Poco::Net::NTLMCredentials::toBase64(message);
      const std::string wire =
          "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM " +
          encoded + "\r\n\r\n";

      Poco::MemoryInputStream stream(wire.data(), wire.size());
      Poco::Net::HTTPResponse response;
      response.read(stream);

      Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
      request.setHost("localhost");
      Poco::Net::HTTPCredentials credentials;
      credentials.authenticate(request, response);
    }
  } catch (const std::exception&) {
  }

  // Preserve the reference target's unmodified bytes-to-HTTP-response path.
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