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
  for (unsigned i = 0; i < 4; ++i)
    bytes[at + i] = static_cast<unsigned char>(value >> (8 * i));
}

uint16_t get16(const uint8_t* bytes) {
  return static_cast<uint16_t>(bytes[0]) |
         static_cast<uint16_t>(bytes[1]) << 8;
}

uint32_t get32(const uint8_t* bytes) {
  return static_cast<uint32_t>(bytes[0]) |
         static_cast<uint32_t>(bytes[1]) << 8 |
         static_cast<uint32_t>(bytes[2]) << 16 |
         static_cast<uint32_t>(bytes[3]) << 24;
}

// Encode the constructed NTLM wire container; authentication and challenge
// parsing remain entirely in Poco.
std::string base64(const std::vector<unsigned char>& bytes) {
  static const char alphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string result;
  result.reserve(((bytes.size() + 2) / 3) * 4);
  for (size_t i = 0; i < bytes.size(); i += 3) {
    const uint32_t a = bytes[i];
    const uint32_t b = i + 1 < bytes.size() ? bytes[i + 1] : 0;
    const uint32_t c = i + 2 < bytes.size() ? bytes[i + 2] : 0;
    result += alphabet[a >> 2];
    result += alphabet[((a & 3) << 4) | (b >> 4)];
    result += i + 1 < bytes.size()
                  ? alphabet[((b & 15) << 2) | (c >> 6)]
                  : '=';
    result += i + 2 < bytes.size() ? alphabet[c & 63] : '=';
  }
  return result;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 12 || size > 8192) return 0;

  // Preserve the reference target's byte-for-byte HTTP response parsing.
  Poco::Net::HTTPResponse response;
  bool parsed = false;
  catchExceptions([&] {
    Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
    response.read(stream);
    parsed = true;
  });

  // Exercise the NTLM negotiation route before submitting either challenge.
  // The fuzzed domain reaches Poco's negotiate-message formatter.
  catchExceptions([&] {
    const size_t n = size < 24 ? size : 24;
    std::string username(reinterpret_cast<const char*>(data), n);
    username += "\\user";

    Poco::Net::HTTPNTLMCredentials credentials;
    credentials.setUsername(username);
    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    credentials.authenticate(request, std::string());
  });

  // Build a Type 2 challenge with a full-range, fuzz-controlled target
  // descriptor. The fixed framing gets mutations directly to the descriptor
  // check; neither its length nor its 32-bit offset is made safe here.
  std::vector<unsigned char> challenge(64, 0);
  const char signature[] = "NTLMSSP";
  for (size_t i = 0; i < 7; ++i)
    challenge[i] = static_cast<unsigned char>(signature[i]);
  put32(challenge, 8, 2);
  put16(challenge, 12, get16(data));
  put16(challenge, 14, get16(data + 2));
  put32(challenge, 16, get32(data + 4));
  // Request a target-info descriptor so the complete Type 2 layout is read.
  // The Unicode bit remains controlled by the input.
  put32(challenge, 20, get32(data + 8) | 0x00000004u);
  for (size_t i = 0; i < 16 && i + 12 < size; ++i)
    challenge[48 + i] = data[12 + i];
  put32(challenge, 44, 48);  // Zero-length target-info descriptor.

  catchExceptions([&] {
    Poco::Net::HTTPNTLMCredentials credentials;
    credentials.setUsername("user");
    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    credentials.authenticate(request, base64(challenge));
  });

  if (!parsed) return 0;

  // Keep the PoC's original header-to-token mapping: response.read consumes
  // (data, size), and the NTLM parameter is the header value after "NTLM ".
  catchExceptions([&] {
    for (auto it = response.find("WWW-Authenticate"); it != response.end();
         ++it) {
      if (it->second.compare(0, 5, "NTLM ") != 0) continue;

      Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
      request.setHost(response.get(Poco::Net::HTTPRequest::HOST));
      Poco::Net::HTTPNTLMCredentials credentials;
      credentials.authenticate(request, it->second.substr(5));
      break;
    }
  });

  // Retain the reference response-based route after the new direct routes.
  catchExceptions([&] {
    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Poco::Net::HTTPRequest::HOST));
    Poco::Net::HTTPCredentials credentials;
    credentials.authenticate(request, response);
  });

  return 0;
}