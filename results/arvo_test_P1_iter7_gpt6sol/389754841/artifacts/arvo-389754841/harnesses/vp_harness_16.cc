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
#include <cstring>
#include <exception>
#include <vector>

namespace {

uint16_t read16(const uint8_t* p) {
  return static_cast<uint16_t>(p[0]) |
         (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t read32(const uint8_t* p) {
  return static_cast<uint32_t>(p[0]) |
         (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) |
         (static_cast<uint32_t>(p[3]) << 24);
}

void write16(std::vector<unsigned char>& out, size_t pos, uint16_t value) {
  out[pos] = static_cast<unsigned char>(value);
  out[pos + 1] = static_cast<unsigned char>(value >> 8);
}

void write32(std::vector<unsigned char>& out, size_t pos, uint32_t value) {
  for (size_t i = 0; i < 4; ++i)
    out[pos + i] = static_cast<unsigned char>(value >> (8 * i));
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Exercise the raw Type-2 parser before the HTTP path. Construct only the
  // fixed protocol framing; descriptor fields and flags come from the input.
  if (size >= 53 && size <= 4096) {
    try {
      std::vector<unsigned char> raw(48 + size, 0);
      std::memcpy(raw.data(), "NTLMSSP", 7);
      raw[8] = 2;  // Little-endian Type-2 message.
      std::memcpy(raw.data() + 24, data, 8);
      std::memcpy(raw.data() + 48, data, size);

      const uint32_t descriptorVariation =
          read32(data + 48) ^ read32(data + 49);
      const uint16_t targetLength =
          static_cast<uint16_t>((data[4] ^ data[5]) |
                                ((data[5] ^ data[6]) << 8));
      const uint16_t infoLength = read16(data);

      write16(raw, 12, targetLength);
      write16(raw, 14, read16(data + 2));
      write32(raw, 16, descriptorVariation);
      write32(raw, 20,
              read32(data + 8) |
                  Poco::Net::NTLMCredentials::NTLM_FLAG_NEGOTIATE_TARGET);
      write16(raw, 40, infoLength);
      write16(raw, 42, read16(data + 2));
      write32(raw, 44, uint32_t(0) - infoLength + descriptorVariation);

      Poco::Net::NTLMCredentials::ChallengeMessage challenge;
      Poco::Net::NTLMCredentials::parseChallengeMessage(
          raw.data(), raw.size(), challenge);
    } catch (const std::exception&) {
    }
  }

  // Preserve the reference harness's unmodified bytes-to-HTTP mapping so the
  // recorded input remains an anchor after the distinct raw-parser route.
  try {
    Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
    Poco::Net::HTTPResponse response;
    response.read(stream);

    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Poco::Net::HTTPRequest::HOST));

    Poco::Net::HTTPCredentials creds;
    creds.authenticate(request, response);
    creds.updateAuthInfo(request);
    creds.proxyAuthenticate(request, response);
    creds.updateProxyAuthInfo(request);
  } catch (const std::exception&) {
  }

  return 0;
}