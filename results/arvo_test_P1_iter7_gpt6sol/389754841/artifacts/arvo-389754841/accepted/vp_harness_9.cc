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
#include "Poco/Net/NTLMCredentials.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <string>
#include <vector>

template <class F>
static void catchExceptions(const F& func) {
  try {
    func();
  } catch (const std::exception&) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size > 4096) return 0;

  try {
    // Preserve the reference harness's bytes-to-HTTPResponse mapping so its
    // recorded input remains a useful seed.
    Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
    Poco::Net::HTTPResponse response;
    response.read(stream);

    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    request.setHost("localhost");
    const auto host = response.find(Poco::Net::HTTPRequest::HOST);
    if (host != response.end()) request.setHost(host->second);

    Poco::Net::HTTPNTLMCredentials ntlm;
    ntlm.setUsername(std::string(
        reinterpret_cast<const char*>(data), std::min(size, size_t{32})));
    ntlm.setPassword("pw");

    // Exercise negotiation on the direct credentials API before supplying a
    // challenge. An exception here must not prevent challenge testing.
    catchExceptions([&] { ntlm.authenticate(request, std::string()); });

    // Build a Type-2 challenge with the mandatory fixed fields. Both buffer
    // descriptors, the remaining flags, and the payload come from fuzz input.
    const size_t payloadSize = std::min(size, size_t{256});
    std::vector<unsigned char> challenge(48 + payloadSize, 0);
    const unsigned char signature[8] = {'N', 'T', 'L', 'M',
                                        'S', 'S', 'P', 0};
    std::memcpy(challenge.data(), signature, sizeof(signature));
    challenge[8] = 2;  // Little-endian Type-2 message.

    const auto inputByte = [&](size_t index) -> unsigned char {
      return index < size ? data[index] : 0;
    };
    for (size_t i = 0; i < 8; ++i) {
      challenge[12 + i] = inputByte(i);       // Target descriptor.
      challenge[40 + i] = inputByte(24 + i);  // Target-info descriptor.
      challenge[24 + i] = inputByte(16 + i);  // Server challenge.
    }

    uint32_t flags = 0;
    for (size_t i = 0; i < 4; ++i)
      flags |= uint32_t(inputByte(8 + i)) << (8 * i);
    flags |= Poco::Net::NTLMCredentials::NTLM_FLAG_NEGOTIATE_TARGET;
    flags |= Poco::Net::NTLMCredentials::NTLM_FLAG_NEGOTIATE_NTLM2_KEY;
    for (size_t i = 0; i < 4; ++i)
      challenge[20 + i] = static_cast<unsigned char>(flags >> (8 * i));

    if (payloadSize)
      std::memcpy(challenge.data() + 48, data, payloadSize);

    catchExceptions([&] {
      ntlm.authenticate(
          request, Poco::Net::NTLMCredentials::toBase64(challenge));
    });

    // Pass the seed's original base64 token directly to the NTLM credentials
    // API, without an HTTPResponse-based authentication call.
    const auto auth = response.find("WWW-Authenticate");
    if (auth != response.end() &&
        auth->second.compare(0, 5, "NTLM ") == 0) {
      catchExceptions([&] {
        ntlm.authenticate(request, auth->second.substr(5));
      });
    }

    // Retain the reference route after the additional direct-API work.
    catchExceptions([&] {
      Poco::Net::HTTPCredentials credentials;
      credentials.authenticate(request, response);
    });
  } catch (const std::exception&) {
    // Malformed HTTP input is expected. In particular, a missing Host header
    // must never escape as an uncaught exception.
  }

  return 0;
}