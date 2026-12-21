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

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 4096) return 0;

  if (size >= 6) {
    try {
      // Exercise negotiation with a fuzz-derived domain before parsing the
      // challenge. Its output also supplies bytes for the challenge body.
      const size_t domainSize = std::min(size, size_t(16));
      std::string account(reinterpret_cast<const char *>(data), domainSize);
      account += "\\u";

      std::string username, domain;
      Poco::Net::NTLMCredentials::splitUsername(account, username, domain);
      Poco::Net::NTLMCredentials::NegotiateMessage negotiate;
      negotiate.domain = domain;
      const std::vector<unsigned char> negotiation =
          Poco::Net::NTLMCredentials::formatNegotiateMessage(negotiate);

      // Type-2 header: a valid, in-bounds UTF-16LE target at offset 48.
      // Only the separate target-info descriptor comes from the fuzz input.
      std::vector<unsigned char> challenge(50, 0);
      const char signature[] = "NTLMSSP";
      for (size_t i = 0; i < 7; ++i)
        challenge[i] = static_cast<unsigned char>(signature[i]);
      challenge[8] = 2;     // Challenge message.
      challenge[12] = 2;    // Target length.
      challenge[14] = 2;    // Target allocated length.
      challenge[16] = 48;   // Target offset.
      challenge[20] = 0x05; // Unicode, negotiated target.
      challenge[21] = 0x02; // Negotiate NTLM.
      challenge[22] = 0x88; // NTLM2 key and target info.
      challenge[48] = 'A';  // In-bounds UTF-16LE target.

      challenge[40] = data[0]; // Target-info length, unrestricted.
      challenge[41] = data[1];
      challenge[42] = data[0]; // Allocated length.
      challenge[43] = data[1];
      for (size_t i = 0; i < 4; ++i)
        challenge[44 + i] = data[2 + i]; // Target-info offset, unrestricted.

      const size_t payloadSize = std::min(size - 6, size_t(64));
      challenge.insert(challenge.end(), data + 6, data + 6 + payloadSize);
      challenge.insert(challenge.end(), negotiation.begin(),
                       negotiation.begin() +
                           std::min(negotiation.size(), size_t(16)));

      const std::string responseText =
          "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM " +
          Poco::Net::NTLMCredentials::toBase64(challenge) + "\r\n\r\n";
      Poco::MemoryInputStream stream(responseText.data(), responseText.size());
      Poco::Net::HTTPResponse response;
      response.read(stream);

      Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
      request.setHost(response.get(Poco::Net::HTTPRequest::HOST));
      Poco::Net::HTTPCredentials credentials;
      credentials.authenticate(request, response);
    } catch (const std::exception &) {
    }
  }

  // Preserve the reference target's unmodified bytes-to-HTTP-response mapping
  // for the recorded seed, after the distinct negotiation and Unicode route.
  try {
    Poco::MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Poco::Net::HTTPResponse response;
    response.read(stream);

    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Poco::Net::HTTPRequest::HOST));

    Poco::Net::HTTPCredentials credentials;
    credentials.authenticate(request, response);
  } catch (const std::exception &) {
  }

  return 0;
}