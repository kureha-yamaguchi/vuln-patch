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
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8 || size > 4096) return 0;

  // Preserve the reference harness's input-to-HTTPResponse mapping so the
  // recorded input supplies its original, fuzzable NTLM descriptor bytes.
  std::vector<unsigned char> decoded;
  try {
    Poco::MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Poco::Net::HTTPResponse response;
    response.read(stream);

    const std::string header = response.get("WWW-Authenticate");
    if (header.compare(0, 5, "NTLM ") == 0)
      decoded = Poco::Net::NTLMCredentials::fromBase64(header.substr(5));
  } catch (const std::exception &) {
  }

  // Generate a real negotiate message from the input. Its bytes become the
  // challenge payload, so this public API affects the buffer size and contents
  // seen by the raw challenge parser.
  std::vector<unsigned char> negotiate;
  try {
    Poco::Net::NTLMCredentials::NegotiateMessage message;
    message.domain.assign(
        reinterpret_cast<const char *>(data + 4),
        std::min(size - 4, static_cast<size_t>(24)));
    negotiate = Poco::Net::NTLMCredentials::formatNegotiateMessage(message);
  } catch (const std::exception &) {
  }

  std::vector<unsigned char> challenge(48, 0);
  const unsigned char type2[] = {
      'N', 'T', 'L', 'M', 'S', 'S', 'P', 0, 2, 0, 0, 0};
  std::memcpy(challenge.data(), type2, sizeof(type2));

  // Keep the decoded PoC's target descriptor intact when available. Otherwise
  // use eight unmodified input bytes as the descriptor.
  const unsigned char *descriptor =
      decoded.size() >= 20 ? decoded.data() + 12 : data;
  std::memcpy(challenge.data() + 12, descriptor, 8);

  const unsigned char *flagBytes =
      decoded.size() >= 24 ? decoded.data() + 20
                           : data + (size >= 30 ? 26 : 0);
  uint32_t flags = 0;
  for (unsigned i = 0; i < 4; ++i)
    flags |= static_cast<uint32_t>(flagBytes[i]) << (8 * i);
  flags |= static_cast<uint32_t>(
      Poco::Net::NTLMCredentials::NTLM_FLAG_NEGOTIATE_TARGET);
  for (unsigned i = 0; i < 4; ++i)
    challenge[20 + i] = static_cast<unsigned char>(flags >> (8 * i));

  if (decoded.size() >= 48)
    std::memcpy(challenge.data() + 40, decoded.data() + 40, 8);

  challenge.insert(challenge.end(), negotiate.begin(), negotiate.end());

  // First test the sibling target-info check: move the fuzz-controlled
  // descriptor there and make the target descriptor empty. Thus the PoC
  // cannot reach its original target-name assignment on this call.
  std::vector<unsigned char> targetInfoChallenge = challenge;
  std::memcpy(targetInfoChallenge.data() + 40, challenge.data() + 12, 8);
  std::fill(targetInfoChallenge.begin() + 12,
            targetInfoChallenge.begin() + 20, 0);

  try {
    Poco::Net::NTLMCredentials::ChallengeMessage parsed;
    Poco::Net::NTLMCredentials::parseChallengeMessage(
        targetInfoChallenge.data(), targetInfoChallenge.size(), parsed);
  } catch (const std::exception &) {
  }

  // Also exercise the original descriptor layout through the public raw API.
  try {
    Poco::Net::NTLMCredentials::ChallengeMessage parsed;
    Poco::Net::NTLMCredentials::parseChallengeMessage(
        challenge.data(), challenge.size(), parsed);
  } catch (const std::exception &) {
  }

  return 0;
}