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

uint8_t inputByte(const uint8_t* data, size_t size, size_t index) {
  return index < size ? data[index] : 0;
}

uint32_t inputWord(const uint8_t* data, size_t size, size_t index) {
  uint32_t value = 0;
  for (unsigned i = 0; i < 4; ++i)
    value |= uint32_t(inputByte(data, size, index + i)) << (8 * i);
  return value;
}

void put16(std::string& message, size_t index, uint16_t value) {
  message[index] = static_cast<char>(value);
  message[index + 1] = static_cast<char>(value >> 8);
}

void put32(std::string& message, size_t index, uint32_t value) {
  for (unsigned i = 0; i < 4; ++i)
    message[index + i] = static_cast<char>(value >> (8 * i));
}

// Construct the challenge envelope; Poco performs the Base64 decoding and
// NTLM parsing under test.
std::string makeChallenge(const uint8_t* data, size_t size, uint32_t offset) {
  std::string message(48, '\0');
  message.replace(0, 7, "NTLMSSP");
  put32(message, 8, 2);

  const uint16_t length =
      uint16_t(inputByte(data, size, 0)) |
      (uint16_t(inputByte(data, size, 1)) << 8);
  put16(message, 12, length);
  put16(message, 14, length);
  put32(message, 16, offset);

  // Negotiate target information so its descriptor is initialized. The input
  // controls whether the target is converted as UTF-16.
  put32(message, 20, 0x00080004u | (inputByte(data, size, 6) & 1u));
  for (size_t i = 0; i < 8; ++i)
    message[24 + i] = static_cast<char>(inputByte(data, size, 7 + i));

  put32(message, 44, 48);  // Empty target-info descriptor.

  if (size > 15) {
    size_t payloadSize = size - 15;
    if (payloadSize > 256) payloadSize = 256;
    message.append(reinterpret_cast<const char*>(data + 15), payloadSize);
  }
  return message;
}

std::string base64(const std::string& bytes) {
  static const char alphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string result;
  result.reserve(((bytes.size() + 2) / 3) * 4);

  for (size_t i = 0; i < bytes.size(); i += 3) {
    const unsigned a = static_cast<unsigned char>(bytes[i]);
    const unsigned b =
        i + 1 < bytes.size() ? static_cast<unsigned char>(bytes[i + 1]) : 0;
    const unsigned c =
        i + 2 < bytes.size() ? static_cast<unsigned char>(bytes[i + 2]) : 0;
    result += alphabet[a >> 2];
    result += alphabet[((a & 3) << 4) | (b >> 4)];
    result += i + 1 < bytes.size()
                  ? alphabet[((b & 15) << 2) | (c >> 6)]
                  : '=';
    result += i + 2 < bytes.size() ? alphabet[c & 63] : '=';
  }
  return result;
}

template <typename F>
void catchExceptions(const F& function) {
  try {
    function();
  } catch (const std::exception&) {
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  Poco::Net::HTTPNTLMCredentials direct;
  direct.setUsername("user");
  direct.setPassword("password");

  // Preserve all 32 offset bits and both length bytes from the fuzz input.
  // This call takes the direct challenge-parameter route before the original
  // response-based route.
  catchExceptions([&] {
    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    direct.authenticate(
        request, base64(makeChallenge(data, size, inputWord(data, size, 2))));
  });

  // Keep the reference harness's raw bytes-to-response mapping. In
  // particular, the recorded HTTP PoC reaches the direct API with its own
  // unmodified Base64 challenge, not a reconstructed token.
  catchExceptions([&] {
    Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
    Poco::Net::HTTPResponse response;
    response.read(stream);

    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Poco::Net::HTTPRequest::HOST));

    for (auto it = response.find("WWW-Authenticate"); it != response.end();
         ++it) {
      const std::string& header = it->second;
      if (header.compare(0, 5, "NTLM ") == 0) {
        catchExceptions([&] { direct.authenticate(request, header.substr(5)); });
      }
    }

    // Bias a second, independently fuzzed descriptor toward 32-bit wraparound.
    // The preceding call retains the entire unmodified offset range.
    catchExceptions([&] {
      Poco::Net::HTTPRequest wrappedRequest(
          Poco::Net::HTTPRequest::HTTP_GET, "/");
      const uint32_t wrappedOffset =
          0xfffffff0u + (inputWord(data, size, 2) & 15u);
      direct.authenticate(
          wrappedRequest, base64(makeChallenge(data, size, wrappedOffset)));
    });

    Poco::Net::HTTPCredentials credentials;
    credentials.authenticate(request, response);
    credentials.updateAuthInfo(request);
    credentials.proxyAuthenticate(request, response);
    credentials.updateProxyAuthInfo(request);
  });

  return 0;
}