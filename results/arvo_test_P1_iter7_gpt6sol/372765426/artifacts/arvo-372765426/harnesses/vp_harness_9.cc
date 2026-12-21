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

template <class F>
void catchExceptions(const F& func) {
  try {
    func();
  } catch (const std::exception&) {
  }
}

void put16(std::vector<unsigned char>& bytes, size_t at, uint16_t value) {
  bytes[at] = static_cast<unsigned char>(value);
  bytes[at + 1] = static_cast<unsigned char>(value >> 8);
}

void put32(std::vector<unsigned char>& bytes, size_t at, uint32_t value) {
  for (unsigned i = 0; i != 4; ++i)
    bytes[at + i] = static_cast<unsigned char>(value >> (8 * i));
}

std::string encodeChallenge(const std::vector<unsigned char>& bytes) {
  static constexpr char alphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string result;
  result.reserve(((bytes.size() + 2) / 3) * 4);

  for (size_t i = 0; i < bytes.size(); i += 3) {
    const uint32_t value =
        (uint32_t(bytes[i]) << 16) |
        (i + 1 < bytes.size() ? uint32_t(bytes[i + 1]) << 8 : 0) |
        (i + 2 < bytes.size() ? uint32_t(bytes[i + 2]) : 0);
    result.push_back(alphabet[(value >> 18) & 63]);
    result.push_back(alphabet[(value >> 12) & 63]);
    result.push_back(i + 1 < bytes.size() ? alphabet[(value >> 6) & 63] : '=');
    result.push_back(i + 2 < bytes.size() ? alphabet[value & 63] : '=');
  }
  return result;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size > 4096) return 0;

  // Exercise the NTLM negotiate-message formatter with the fuzzed bytes as
  // the domain. This is a different conversion path from challenge parsing,
  // and runs before the recorded PoC can reach its original crash.
  catchExceptions([&] {
    Poco::Net::HTTPNTLMCredentials credentials;
    credentials.setUsername(
        std::string(reinterpret_cast<const char*>(data), size) + "\\user");
    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    credentials.authenticate(request, std::string());
  });

  if (size >= 6) {
    // Type 2 challenge: an in-buffer UTF-16 target followed by a separate
    // target-info descriptor. Preserve the full fuzzed descriptor values,
    // including offsets that wrap when added to their lengths.
    const uint16_t infoLength =
        uint16_t(data[0]) | (uint16_t(data[1]) << 8);
    const uint32_t infoOffset =
        uint32_t(data[2]) | (uint32_t(data[3]) << 8) |
        (uint32_t(data[4]) << 16) | (uint32_t(data[5]) << 24);

    std::vector<unsigned char> challenge(64, 0);
    const char signature[] = "NTLMSSP";
    for (unsigned i = 0; i != 7; ++i)
      challenge[i] = static_cast<unsigned char>(signature[i]);
    put32(challenge, 8, 2);        // Challenge message.
    put16(challenge, 12, 4);       // Target: two UTF-16LE code units.
    put16(challenge, 14, 4);
    put32(challenge, 16, 56);
    put32(challenge, 20, 0x00880005);  // Unicode, target, NTLM2 key, target info.
    put16(challenge, 40, infoLength);
    put16(challenge, 42, infoLength);
    put32(challenge, 44, infoOffset);
    challenge[56] = 'T';
    challenge[58] = 'A';

    catchExceptions([&] {
      Poco::Net::HTTPNTLMCredentials credentials;
      credentials.setUsername("user");
      credentials.setPassword("password");
      Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
      credentials.authenticate(request, encodeChallenge(challenge));
    });
  }

  // Keep the reference harness's raw bytes-to-HTTPResponse mapping. In
  // particular, the recorded PoC remains an unmodified HTTP input.
  catchExceptions([&] {
    Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
    Poco::Net::HTTPResponse response;
    response.read(stream);

    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Poco::Net::HTTPRequest::HOST));

    Poco::Net::HTTPCredentials credentials;
    credentials.authenticate(request, response);
  });

  return 0;
}