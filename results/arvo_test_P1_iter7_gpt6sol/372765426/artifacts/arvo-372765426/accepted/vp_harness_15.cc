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
#include <cstring>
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

// Encoding glue for a constructed challenge; decoding remains Poco's work.
std::string base64(const unsigned char* bytes, std::size_t length) {
  static const char alphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string result;
  result.reserve(((length + 2) / 3) * 4);

  for (std::size_t i = 0; i < length; i += 3) {
    const unsigned value =
        (static_cast<unsigned>(bytes[i]) << 16) |
        (i + 1 < length ? static_cast<unsigned>(bytes[i + 1]) << 8 : 0) |
        (i + 2 < length ? static_cast<unsigned>(bytes[i + 2]) : 0);
    result += alphabet[(value >> 18) & 63];
    result += alphabet[(value >> 12) & 63];
    result += i + 1 < length ? alphabet[(value >> 6) & 63] : '=';
    result += i + 2 < length ? alphabet[value & 63] : '=';
  }
  return result;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 16 || size > 4096) return 0;

  // Keep the domain valid UTF-8 while making negotiation consume fuzzed bytes.
  static const char hex[] = "0123456789ABCDEF";
  std::string domain;
  for (std::size_t i = 0; i < std::min(size, std::size_t(16)); ++i) {
    domain += hex[data[i] >> 4];
    domain += hex[data[i] & 15];
  }

  Poco::Net::HTTPNTLMCredentials credentials;
  credentials.setUsername(domain + "\\tester");
  credentials.setPassword("password");

  // Do real negotiation before submitting either challenge. This exercises
  // NTLM negotiate-message formatting, a route absent from the original
  // response-dispatch harness.
  catchExceptions([&] {
    Poco::Net::HTTPRequest negotiate(Poco::Net::HTTPRequest::HTTP_GET, "/");
    negotiate.setHost("localhost");
    credentials.authenticate(negotiate, std::string());
  });

  // A Type 2 challenge with independently fuzzed target and target-info
  // descriptors. Copy their complete fields, including all offset bits.
  unsigned char challenge[64] = {};
  std::memcpy(challenge, "NTLMSSP\0", 8);
  challenge[8] = 2;
  std::memcpy(challenge + 12, data, 8);   // target descriptor
  challenge[20] = static_cast<unsigned char>(0x04 | (data[12] & 1));
  challenge[22] = 0x08;                   // NTLMv2 key flag
  std::memcpy(challenge + 24, data + 8, 8);
  std::memcpy(challenge + 40, data + 8, 8);  // target-info descriptor
  const std::size_t payload = std::min(size - 16, std::size_t(16));
  std::memcpy(challenge + 48, data + 16, payload);

  catchExceptions([&] {
    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    request.setHost("localhost");
    credentials.authenticate(request, base64(challenge, sizeof(challenge)));
  });

  // Preserve the recorded PoC's raw bytes-to-HTTPResponse mapping, then pass
  // its NTLM challenge through the direct challenge-parameter overload.
  catchExceptions([&] {
    Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
    Poco::Net::HTTPResponse response;
    response.read(stream);

    const auto header = response.find("WWW-Authenticate");
    if (header == response.end() ||
        header->second.compare(0, 5, "NTLM ") != 0) {
      return;
    }

    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Poco::Net::HTTPRequest::HOST));
    credentials.authenticate(request, header->second.substr(5));
  });

  return 0;
}