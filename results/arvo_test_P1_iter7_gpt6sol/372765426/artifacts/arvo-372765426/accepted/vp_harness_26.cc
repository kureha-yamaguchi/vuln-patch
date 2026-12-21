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

namespace {

template <class F>
void catchExceptions(const F& func) {
  try {
    func();
  } catch (const std::exception&) {
  }
}

uint16_t read16(const uint8_t* p) {
  return static_cast<uint16_t>(p[0]) |
         static_cast<uint16_t>(static_cast<uint16_t>(p[1]) << 8);
}

uint32_t read32(const uint8_t* p) {
  return static_cast<uint32_t>(p[0]) |
         (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) |
         (static_cast<uint32_t>(p[3]) << 24);
}

void put16(std::string& s, size_t pos, uint16_t value) {
  s[pos] = static_cast<char>(value);
  s[pos + 1] = static_cast<char>(value >> 8);
}

void put32(std::string& s, size_t pos, uint32_t value) {
  for (unsigned i = 0; i < 4; ++i)
    s[pos + i] = static_cast<char>(value >> (8 * i));
}

// Serialization for the synthetic HTTP challenge; the original input is
// separately passed unchanged to HTTPResponse::read.
std::string base64(const std::string& bytes) {
  static const char alphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string result;
  result.reserve(((bytes.size() + 2) / 3) * 4);
  for (size_t i = 0; i < bytes.size(); i += 3) {
    const unsigned a = static_cast<unsigned char>(bytes[i]);
    const unsigned b = i + 1 < bytes.size()
                           ? static_cast<unsigned char>(bytes[i + 1])
                           : 0;
    const unsigned c = i + 2 < bytes.size()
                           ? static_cast<unsigned char>(bytes[i + 2])
                           : 0;
    result += alphabet[a >> 2];
    result += alphabet[((a & 3) << 4) | (b >> 4)];
    result += i + 1 < bytes.size() ? alphabet[((b & 15) << 2) | (c >> 6)]
                                   : '=';
    result += i + 2 < bytes.size() ? alphabet[c & 63] : '=';
  }
  return result;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 15 || size > 4096) return 0;

  Poco::Net::HTTPNTLMCredentials creds;
  creds.setUsername(
      std::string(reinterpret_cast<const char*>(data), size) + "\\user");
  creds.setPassword("password");

  Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");

  // Exercise the negotiate-message formatter with a fuzzed domain before
  // either challenge can reproduce the known conversion crash.
  catchExceptions([&] { creds.authenticate(request, std::string()); });

  // Independently construct a Type 2 challenge. Both descriptor offsets and
  // lengths retain their full wire ranges, including overflowing sums.
  std::string challenge(48, '\0');
  challenge.replace(0, 8, "NTLMSSP\0", 8);
  put32(challenge, 8, 2);
  put16(challenge, 12, read16(data + 4));
  put16(challenge, 14, read16(data + 6));
  put32(challenge, 16, read32(data));
  put32(challenge, 20, 0x00880004u | (data[14] & 1u));
  put16(challenge, 40, read16(data + 8));
  put16(challenge, 42, read16(data + 8));
  put32(challenge, 44, read32(data + 10));
  challenge.append(reinterpret_cast<const char*>(data + 15), size - 15);

  catchExceptions([&] {
    Poco::Net::HTTPResponse synthetic;
    synthetic.set("WWW-Authenticate", "NTLM " + base64(challenge));
    Poco::Net::HTTPRequest syntheticRequest(Poco::Net::HTTPRequest::HTTP_GET,
                                             "/");
    creds.authenticate(syntheticRequest, synthetic);
  });

  // Preserve the reference target's bytes-to-response mapping for the PoC.
  catchExceptions([&] {
    Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
    Poco::Net::HTTPResponse response;
    response.read(stream);

    Poco::Net::HTTPRequest originalRequest(Poco::Net::HTTPRequest::HTTP_GET,
                                            "/");
    originalRequest.setHost(response.get(Poco::Net::HTTPRequest::HOST));
    creds.authenticate(originalRequest, response);
  });

  return 0;
}