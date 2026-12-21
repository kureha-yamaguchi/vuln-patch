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
#include <cstring>
#include <exception>
#include <string>
#include <vector>

namespace {

// Serialize the constructed challenge for the direct authentication-parameter
// API. The original HTTP input is never encoded or otherwise transformed.
std::string challengeToken(const std::vector<unsigned char>& bytes) {
  static constexpr char alphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string result;
  result.reserve(((bytes.size() + 2) / 3) * 4);

  for (std::size_t i = 0; i < bytes.size(); i += 3) {
    const unsigned int value =
        (static_cast<unsigned int>(bytes[i]) << 16) |
        (i + 1 < bytes.size()
             ? static_cast<unsigned int>(bytes[i + 1]) << 8
             : 0) |
        (i + 2 < bytes.size() ? bytes[i + 2] : 0);
    result.push_back(alphabet[(value >> 18) & 63]);
    result.push_back(alphabet[(value >> 12) & 63]);
    result.push_back(i + 1 < bytes.size() ? alphabet[(value >> 6) & 63] : '=');
    result.push_back(i + 2 < bytes.size() ? alphabet[value & 63] : '=');
  }
  return result;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 28 || size > 4096) return 0;

  Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
  request.setHost("localhost");
  Poco::Net::HTTPNTLMCredentials credentials;
  credentials.setUsername("fuzz");
  credentials.setPassword("password");

  // Start a real NTLM handshake before supplying either challenge. This
  // exercises negotiation-message construction, then reuses the credentials
  // and request for the direct challenge-parameter calls.
  try {
    credentials.authenticate(request, std::string());
  } catch (const std::exception&) {
  }

  for (unsigned int mode = 0; mode < 2; ++mode) {
    // Type-2 NTLMSSP message: fixed signature, type, challenge and layout.
    // The complete eight-byte descriptor under test is copied from the fuzz
    // input, including its unconstrained 32-bit offset.
    std::vector<unsigned char> message(48 + size - 28, 0);
    std::memcpy(message.data(), "NTLMSSP\0", 8);
    message[8] = 2;
    std::memcpy(message.data() + 20, data + 16, 4);
    message[20] |= 0x04;  // NEGOTIATE_TARGET: read the target-info descriptor.
    message[22] |= 0x08;  // NEGOTIATE_NTLM2_KEY.
    std::memcpy(message.data() + 24, data + 20, 8);

    if (mode == 0) {
      // Fuzz the target descriptor; leave target-info empty.
      std::memcpy(message.data() + 12, data, 8);
      message[44] = 48;
    } else {
      // Reach the independent target-info range check with a valid, empty
      // target descriptor.
      message[16] = 48;
      std::memcpy(message.data() + 40, data + 8, 8);
    }

    if (size > 28)
      std::memcpy(message.data() + 48, data + 28, size - 28);

    try {
      credentials.authenticate(request, challengeToken(message));
    } catch (const std::exception&) {
    }
  }

  // Preserve the reference harness's raw bytes-to-HTTPResponse mapping for
  // the recorded PoC, but pass its NTLM parameter to the direct overload
  // rather than authenticating from an HTTPResponse.
  try {
    Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
    Poco::Net::HTTPResponse response;
    response.read(stream);

    const auto it = response.find("WWW-Authenticate");
    if (it != response.end() &&
        it->second.compare(0, 5, "NTLM ") == 0) {
      Poco::Net::HTTPRequest anchoredRequest(
          Poco::Net::HTTPRequest::HTTP_GET, "/");
      anchoredRequest.setHost("localhost");
      Poco::Net::HTTPNTLMCredentials anchoredCredentials;
      anchoredCredentials.setUsername("fuzz");
      anchoredCredentials.setPassword("password");
      anchoredCredentials.authenticate(anchoredRequest, it->second.substr(5));
    }
  } catch (const std::exception&) {
  }

  return 0;
}