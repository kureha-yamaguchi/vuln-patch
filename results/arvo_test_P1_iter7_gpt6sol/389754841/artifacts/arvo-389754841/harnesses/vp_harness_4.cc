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
#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 36 || size > 4096) return 0;

  // Construct a raw Type-2 challenge. Descriptor bytes, flags, and payload
  // come from the fuzz input; only the signature, type, and required target
  // negotiation flag are fixed.
  std::vector<unsigned char> raw(48 + size - 36, 0);
  std::memcpy(raw.data(), "NTLMSSP\0", 8);
  raw[8] = 2;
  std::memcpy(raw.data() + 12, data, 8);       // target descriptor
  std::memcpy(raw.data() + 20, data + 8, 4);   // flags
  raw[20] |= static_cast<unsigned char>(
      Poco::Net::NTLMCredentials::NTLM_FLAG_NEGOTIATE_TARGET);
  std::memcpy(raw.data() + 24, data + 12, 8);  // challenge
  std::memcpy(raw.data() + 32, data + 20, 8);  // reserved
  std::memcpy(raw.data() + 40, data + 28, 8);  // target-info descriptor
  std::memcpy(raw.data() + 48, data + 36, size - 36);

  try {
    Poco::Net::NTLMCredentials::ChallengeMessage message;
    Poco::Net::NTLMCredentials::parseChallengeMessage(
        raw.data(), raw.size(), message);
  } catch (const std::exception &) {
  }

  try {
    // Preserve the reference harness's bytes-to-HTTPResponse mapping for the
    // recorded seed.
    Poco::MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Poco::Net::HTTPResponse response;
    response.read(stream);

    try {
      const std::string header = response.get("WWW-Authenticate");
      if (header.compare(0, 5, "NTLM ") == 0) {
        const std::vector<unsigned char> decoded =
            Poco::Net::NTLMCredentials::fromBase64(header.substr(5));

        if (decoded.size() >= 20 && decoded.size() <= 4096) {
          // Transplant the fuzz-derived target descriptor into the separate
          // target-info descriptor path. A zero-length target avoids the
          // original target-name assignment before that path is reached.
          std::vector<unsigned char> sibling(48 + decoded.size(), 0);
          std::memcpy(sibling.data(), "NTLMSSP\0", 8);
          sibling[8] = 2;
          std::memcpy(sibling.data() + 20, raw.data() + 20, 4);
          std::memcpy(sibling.data() + 24, raw.data() + 24, 16);
          std::memcpy(sibling.data() + 40, decoded.data() + 12, 8);
          std::memcpy(sibling.data() + 48, decoded.data(), decoded.size());

          try {
            Poco::Net::NTLMCredentials::ChallengeMessage message;
            Poco::Net::NTLMCredentials::parseChallengeMessage(
                sibling.data(), sibling.size(), message);
          } catch (const std::exception &) {
          }

          // Also exercise the public parser with the server's unmodified raw
          // challenge, without an HTTP authentication wrapper.
          try {
            Poco::Net::NTLMCredentials::ChallengeMessage message;
            Poco::Net::NTLMCredentials::parseChallengeMessage(
                decoded.data(), decoded.size(), message);
          } catch (const std::exception &) {
          }
        }
      }
    } catch (const std::exception &) {
    }

    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Poco::Net::HTTPRequest::HOST));
    Poco::Net::HTTPCredentials creds;
    creds.authenticate(request, response);
  } catch (const std::exception &) {
  }

  return 0;
}