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
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 20 || size > 4096) return 0;

  // Construct a raw Type-2 message. The descriptor lengths, offsets and
  // flags retain their full fuzz-controlled ranges.
  std::vector<unsigned char> raw(48 + size - 20, 0);
  const unsigned char signature[] = {'N', 'T', 'L', 'M', 'S', 'S', 'P', 0};
  std::memcpy(raw.data(), signature, sizeof(signature));
  raw[8] = 2;
  std::memcpy(raw.data() + 12, data, 8);       // Target descriptor.

  uint32_t flags = uint32_t(data[8]) | (uint32_t(data[9]) << 8) |
                   (uint32_t(data[10]) << 16) | (uint32_t(data[11]) << 24);
  flags |= Poco::Net::NTLMCredentials::NTLM_FLAG_NEGOTIATE_TARGET;
  for (unsigned i = 0; i < 4; ++i)
    raw[20 + i] = static_cast<unsigned char>(flags >> (8 * i));

  std::memcpy(raw.data() + 40, data + 12, 8);  // Target-info descriptor.
  if (size > 20)
    std::memcpy(raw.data() + 48, data + 20, size - 20);

  // Exercise the preceding NTLM negotiation stage with these same input
  // bytes before parsing the server challenge.
  try {
    Poco::Net::NTLMCredentials::NegotiateMessage negotiate;
    negotiate.domain.assign(reinterpret_cast<const char *>(data), size);
    const auto encoded =
        Poco::Net::NTLMCredentials::formatNegotiateMessage(negotiate);
    for (size_t i = 0; i < 8 && i < encoded.size(); ++i)
      raw[24 + i] = encoded[encoded.size() - 1 - i];
  } catch (const std::exception &) {
  }

  try {
    Poco::Net::NTLMCredentials::ChallengeMessage challenge;
    if (Poco::Net::NTLMCredentials::parseChallengeMessage(
            raw.data(), raw.size(), challenge)) {
      const auto outOfBounds = [&](size_t descriptor) {
        const uint64_t length = uint64_t(raw[descriptor]) |
                                (uint64_t(raw[descriptor + 1]) << 8);
        const uint64_t offset = uint64_t(raw[descriptor + 4]) |
                                (uint64_t(raw[descriptor + 5]) << 8) |
                                (uint64_t(raw[descriptor + 6]) << 16) |
                                (uint64_t(raw[descriptor + 7]) << 24);
        return length != 0 &&
               (offset > raw.size() || length > raw.size() - offset);
      };
      if (outOfBounds(12) || outOfBounds(40)) {
        std::fprintf(stderr,
                     "[oracle:ntlm-raw-range] accepted an out-of-bounds "
                     "nonempty descriptor\n");
        std::abort();
      }
    }
  } catch (const std::exception &) {
  }

  // Preserve the reference harness's bytes-to-HTTPResponse mapping so the
  // recorded seed remains an anchor while mutations explore the raw route.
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