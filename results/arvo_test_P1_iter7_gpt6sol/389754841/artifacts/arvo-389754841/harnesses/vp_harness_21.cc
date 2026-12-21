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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0 || size > 4096) return 0;

  Poco::Net::HTTPNTLMCredentials credentials;
  credentials.setUsername(std::string(
      reinterpret_cast<const char *>(data), std::min(size, size_t{64})));
  credentials.setPassword("fuzz");

  Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
  request.setHost("localhost");

  // Start a real NTLM exchange before submitting either challenge. This
  // exercises negotiation and its message formatter with the fuzzed username.
  try {
    credentials.authenticate(request, std::string());
  } catch (const std::exception &) {
  }

  // Construct a Type-2 challenge. Both descriptors retain all fuzzed bits:
  // in particular, their 32-bit offsets are not reduced to the buffer size.
  std::vector<unsigned char> challenge(48, 0);
  const char signature[] = "NTLMSSP";
  for (size_t i = 0; i < 7; ++i)
    challenge[i] = static_cast<unsigned char>(signature[i]);
  challenge[8] = 2;

  auto copyBytes = [&](size_t inputOffset, size_t outputOffset, size_t count) {
    for (size_t i = 0; i < count && inputOffset + i < size; ++i)
      challenge[outputOffset + i] = data[inputOffset + i];
  };
  copyBytes(0, 12, 8);   // Target length, reserved field, and offset.
  copyBytes(8, 40, 8);   // Target-info length, reserved field, and offset.
  copyBytes(20, 24, 8);  // Server challenge.
  copyBytes(28, 32, 8);  // Reserved bytes.

  uint32_t flags = 0;
  for (size_t i = 0; i < 4 && 16 + i < size; ++i)
    flags |= uint32_t{data[16 + i]} << (8 * i);
  flags |= Poco::Net::NTLMCredentials::NTLM_FLAG_NEGOTIATE_TARGET;
  flags |= Poco::Net::NTLMCredentials::NTLM_FLAG_NEGOTIATE_NTLM2_KEY;
  for (size_t i = 0; i < 4; ++i)
    challenge[20 + i] = static_cast<unsigned char>(flags >> (8 * i));

  for (size_t i = 36; i < size && i < 548; ++i)
    challenge.push_back(data[i]);

  try {
    credentials.authenticate(
        request, Poco::Net::NTLMCredentials::toBase64(challenge));
  } catch (const std::exception &) {
  }

  // Preserve the reference harness's unmodified data-to-HTTPResponse mapping
  // for the recorded seed, but submit its token through the direct overload.
  try {
    Poco::MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Poco::Net::HTTPResponse response;
    response.read(stream);

    request.setHost(response.get(Poco::Net::HTTPRequest::HOST));
    auto header = response.find("WWW-Authenticate");
    if (header != response.end() && header->second.compare(0, 5, "NTLM ") == 0)
      credentials.authenticate(request, header->second.substr(5));
  } catch (const std::exception &) {
  }

  return 0;
}