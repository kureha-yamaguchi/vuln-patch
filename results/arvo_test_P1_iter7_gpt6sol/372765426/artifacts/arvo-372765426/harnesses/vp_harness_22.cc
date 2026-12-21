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

std::string encodeChallenge(const std::vector<unsigned char>& bytes) {
  static const char alphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string result;
  result.reserve(((bytes.size() + 2) / 3) * 4);

  for (std::size_t i = 0; i < bytes.size(); i += 3) {
    const unsigned value = (static_cast<unsigned>(bytes[i]) << 16) |
                           (i + 1 < bytes.size()
                                ? static_cast<unsigned>(bytes[i + 1]) << 8
                                : 0) |
                           (i + 2 < bytes.size() ? bytes[i + 2] : 0);
    result += alphabet[(value >> 18) & 63];
    result += alphabet[(value >> 12) & 63];
    result += i + 1 < bytes.size() ? alphabet[(value >> 6) & 63] : '=';
    result += i + 2 < bytes.size() ? alphabet[value & 63] : '=';
  }
  return result;
}

void authenticateResponse(Poco::Net::HTTPNTLMCredentials& credentials,
                          const std::string& wireResponse) {
  Poco::MemoryInputStream stream(wireResponse.data(), wireResponse.size());
  Poco::Net::HTTPResponse response;
  response.read(stream);

  Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
  credentials.authenticate(request, response);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 16 || size > 4096) return 0;

  // Keep credential text valid UTF-8 while making the successful NTLMv2
  // authentication path depend on this input.
  static const char hex[] = "0123456789abcdef";
  std::string password;
  const std::size_t passwordBytes = size < 128 ? size : 128;
  password.reserve(passwordBytes * 2);
  for (std::size_t i = 0; i < passwordBytes; ++i) {
    password += hex[data[i] >> 4];
    password += hex[data[i] & 15];
  }

  try {
    Poco::Net::HTTPNTLMCredentials credentials;
    credentials.setUsername("user");
    credentials.setPassword(password);

    // A valid Type 2 response goes through NTLMv2 hashing and authenticate
    // message formatting before the potentially crashing anchored call.
    const std::string validResponse =
        "HTTP/1.1 401 Unauthorized\r\n"
        "WWW-Authenticate: NTLM "
        "TlRMTVNTUAACAAAAAAAAAAAAAAFAIgA"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\n\r\n";
    try {
      authenticateResponse(credentials, validResponse);
    } catch (const std::exception&) {
    }

    // Build a separate Type 2 response with unrestricted, input-controlled
    // target and target-info descriptors. Both offset-plus-length checks are
    // exercised through the HTTPResponse authentication overload.
    std::vector<unsigned char> challenge(48, 0);
    const unsigned char signature[] = {'N', 'T', 'L', 'M', 'S', 'S', 'P', 0};
    for (std::size_t i = 0; i < sizeof(signature); ++i)
      challenge[i] = signature[i];
    challenge[8] = 2;

    challenge[12] = data[0];
    challenge[13] = data[1];
    challenge[14] = data[2];
    challenge[15] = data[3];
    for (unsigned i = 0; i < 4; ++i) challenge[16 + i] = data[4 + i];

    // Unicode, NTLMv2 key, and negotiated target information.
    challenge[20] = 0x05;
    challenge[22] = 0x88;
    for (unsigned i = 0; i < 8; ++i) challenge[24 + i] = data[8 + i];

    challenge[40] = data[8];
    challenge[41] = data[9];
    challenge[42] = data[10];
    challenge[43] = data[11];
    for (unsigned i = 0; i < 4; ++i) challenge[44 + i] = data[12 + i];

    const std::size_t payloadBytes = size < 192 ? size : 192;
    challenge.insert(challenge.end(), data, data + payloadBytes);

    const std::string variantResponse =
        "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM " +
        encodeChallenge(challenge) + "\r\n\r\n";
    try {
      authenticateResponse(credentials, variantResponse);
    } catch (const std::exception&) {
    }

    // Preserve the reference harness's exact bytes-to-HTTPResponse mapping
    // for the recorded PoC, but enter through the direct NTLM overload.
    Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
    Poco::Net::HTTPResponse response;
    response.read(stream);
    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Poco::Net::HTTPRequest::HOST));
    credentials.authenticate(request, response);
  } catch (const std::exception&) {
  }

  return 0;
}