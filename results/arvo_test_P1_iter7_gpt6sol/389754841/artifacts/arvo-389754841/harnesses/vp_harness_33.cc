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

#include <cstddef>
#include <cstdint>
#include <exception>
#include <string>
#include <vector>

namespace {

void put16(std::vector<unsigned char>& bytes, std::size_t at,
           std::uint16_t value) {
  bytes[at] = static_cast<unsigned char>(value);
  bytes[at + 1] = static_cast<unsigned char>(value >> 8);
}

void put32(std::vector<unsigned char>& bytes, std::size_t at,
           std::uint32_t value) {
  for (unsigned i = 0; i < 4; ++i)
    bytes[at + i] = static_cast<unsigned char>(value >> (8 * i));
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 6 || size > 4096) return 0;

  const std::string input(reinterpret_cast<const char*>(data), size);

  // Exercise the negotiation mode first. Unlike a challenge response, this
  // calls formatNegotiateMessage with a domain supplied by the fuzz input.
  try {
    Poco::Net::NTLMCredentials::NegotiateMessage negotiate;
    negotiate.domain = input;
    (void)Poco::Net::NTLMCredentials::formatNegotiateMessage(negotiate);
  } catch (const std::exception&) {
  }

  Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
  request.setHost("localhost");
  Poco::Net::HTTPNTLMCredentials ntlm;
  ntlm.setUsername("fuzzer");
  ntlm.setPassword("password");

  try {
    ntlm.authenticate(request, std::string());
  } catch (const std::exception&) {
  }

  // Type-2 header: an in-bounds UTF-16LE target at offset 48, followed by
  // optional data. Only the target-info descriptor's range is fuzz-controlled.
  std::size_t extra = size - 6;
  if (extra > 32) extra = 32;
  std::vector<unsigned char> challenge(50 + extra, 0);
  const unsigned char signature[] = {'N', 'T', 'L', 'M', 'S', 'S', 'P', 0};
  for (std::size_t i = 0; i < sizeof(signature); ++i)
    challenge[i] = signature[i];

  put32(challenge, 8, 2);       // Challenge message.
  put16(challenge, 12, 2);      // UTF-16LE target length.
  put16(challenge, 14, 2);
  put32(challenge, 16, 48);     // Target is entirely inside the buffer.
  put32(challenge, 20, 0x00880005u);  // Unicode, target, NTLM2, target-info.

  for (unsigned i = 0; i < 8; ++i)
    challenge[24 + i] = data[i % size];

  const std::uint16_t infoLength =
      static_cast<std::uint16_t>(data[4]) |
      (static_cast<std::uint16_t>(data[5]) << 8);
  const std::uint32_t infoOffset =
      static_cast<std::uint32_t>(data[0]) |
      (static_cast<std::uint32_t>(data[1]) << 8) |
      (static_cast<std::uint32_t>(data[2]) << 16) |
      (static_cast<std::uint32_t>(data[3]) << 24);
  put16(challenge, 40, infoLength);
  put16(challenge, 42, infoLength);
  put32(challenge, 44, infoOffset);

  challenge[48] = data[0];  // A valid, single-code-unit UTF-16LE target.
  challenge[49] = 0;
  for (std::size_t i = 0; i < extra; ++i)
    challenge[50 + i] = data[6 + i];

  try {
    const std::string token =
        Poco::Net::NTLMCredentials::toBase64(challenge);
    const std::string wire =
        "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM " +
        token + "\r\n\r\n";
    Poco::MemoryInputStream stream(wire.data(), wire.size());
    Poco::Net::HTTPResponse response;
    response.read(stream);
    ntlm.authenticate(request, response);
  } catch (const std::exception&) {
  }

  // Preserve the recorded PoC's original bytes-to-API mapping as an anchor.
  try {
    Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
    Poco::Net::HTTPResponse response;
    response.read(stream);

    Poco::Net::HTTPRequest anchoredRequest(
        Poco::Net::HTTPRequest::HTTP_GET, "/");
    anchoredRequest.setHost(response.get(Poco::Net::HTTPRequest::HOST));

    Poco::Net::HTTPCredentials credentials;
    credentials.authenticate(anchoredRequest, response);
  } catch (const std::exception&) {
  }

  return 0;
}