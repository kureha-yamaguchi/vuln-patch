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
  if (size < 28 || size > 4096) return 0;

  Poco::Net::HTTPNTLMCredentials credentials;
  credentials.setUsername("DOMAIN\\user");
  credentials.setPassword("password");
  credentials.setHost("localhost");

  // Exercise the empty-parameter negotiation mode before presenting a
  // challenge. This reaches negotiate-message formatting, rather than merely
  // repeating the response-header authentication route.
  catchExceptions([&] {
    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    request.setHost("localhost");
    credentials.authenticate(request, std::string());
  });

  // Preserve the reference target's exact bytes-to-HTTPResponse mapping for
  // the recorded seed, but pass its token to the direct-parameter overload.
  catchExceptions([&] {
    Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
    Poco::Net::HTTPResponse response;
    response.read(stream);

    Poco::Net::HTTPResponse::ConstIterator it =
        response.find("WWW-Authenticate");
    if (it == response.end() || it->second.compare(0, 5, "NTLM ") != 0)
      return;

    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Poco::Net::HTTPRequest::HOST));
    credentials.authenticate(request, it->second.substr(5));
  });

  // Also construct a Type-2 token directly. The complete, unconstrained
  // descriptor fields come from fuzz bytes; only the framing and flags needed
  // to traverse the target-info branch are supplied by the harness.
  catchExceptions([&] {
    const size_t payloadSize = std::min(size, size_t(512));
    std::vector<unsigned char> challenge(48 + payloadSize, 0);
    const unsigned char signature[] = {'N', 'T', 'L', 'M',
                                       'S', 'S', 'P', 0};
    std::copy(signature, signature + 8, challenge.begin());
    challenge[8] = 2;  // Type-2 challenge.

    std::copy(data, data + 8, challenge.begin() + 12);   // Target descriptor.
    std::copy(data + 12, data + 20,
              challenge.begin() + 40);                  // Target-info descriptor.
    std::copy(data + 20, data + 28,
              challenge.begin() + 24);                  // Server challenge.
    std::copy(data, data + payloadSize,
              challenge.begin() + 48);

    unsigned int flags = static_cast<unsigned int>(data[8]) |
                         (static_cast<unsigned int>(data[9]) << 8) |
                         (static_cast<unsigned int>(data[10]) << 16) |
                         (static_cast<unsigned int>(data[11]) << 24);
    flags |= Poco::Net::NTLMCredentials::NTLM_FLAG_NEGOTIATE_TARGET;
    flags |= Poco::Net::NTLMCredentials::NTLM_FLAG_NEGOTIATE_NTLM2_KEY;
    for (unsigned int i = 0; i < 4; ++i)
      challenge[20 + i] = static_cast<unsigned char>(flags >> (8 * i));

    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    request.setHost("localhost");
    credentials.authenticate(
        request, Poco::Net::NTLMCredentials::toBase64(challenge));
  });

  return 0;
}