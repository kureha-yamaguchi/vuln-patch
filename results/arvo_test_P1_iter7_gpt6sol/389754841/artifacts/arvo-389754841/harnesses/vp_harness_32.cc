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
#include <exception>
#include <string>
#include <vector>

namespace {

void put16(std::vector<unsigned char>& out, size_t pos, uint16_t value) {
  out[pos] = static_cast<unsigned char>(value);
  out[pos + 1] = static_cast<unsigned char>(value >> 8);
}

void put32(std::vector<unsigned char>& out, size_t pos, uint32_t value) {
  for (unsigned i = 0; i < 4; ++i)
    out[pos + i] = static_cast<unsigned char>(value >> (8 * i));
}

std::string base64(const std::vector<unsigned char>& bytes) {
  static const char alphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string result;
  result.reserve(((bytes.size() + 2) / 3) * 4);

  for (size_t i = 0; i < bytes.size(); i += 3) {
    const unsigned a = bytes[i];
    const unsigned b = i + 1 < bytes.size() ? bytes[i + 1] : 0;
    const unsigned c = i + 2 < bytes.size() ? bytes[i + 2] : 0;
    result += alphabet[a >> 2];
    result += alphabet[((a & 3) << 4) | (b >> 4)];
    result += i + 1 < bytes.size()
                  ? alphabet[((b & 15) << 2) | (c >> 6)]
                  : '=';
    result += i + 2 < bytes.size() ? alphabet[c & 63] : '=';
  }
  return result;
}

void authenticateChallenge(Poco::Net::HTTPNTLMCredentials& ntlm,
                           Poco::Net::HTTPRequest& request,
                           const std::vector<unsigned char>& challenge) {
  const std::string wire =
      "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM " +
      base64(challenge) + "\r\n\r\n";
  Poco::MemoryInputStream stream(wire.data(), wire.size());
  Poco::Net::HTTPResponse response;
  response.read(stream);
  ntlm.authenticate(request, response);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 6 || size > 4096) return 0;

  const uint16_t infoLength =
      static_cast<uint16_t>(data[0] | (uint16_t(data[1]) << 8));
  const uint32_t rawOffset =
      uint32_t(data[2]) | (uint32_t(data[3]) << 8) |
      (uint32_t(data[4]) << 16) | (uint32_t(data[5]) << 24);

  // Type 2: an in-bounds UTF-16LE target, followed by a separately checked
  // target-info descriptor. Both descriptor length and the unrestricted
  // 32-bit offset come from the fuzz input.
  std::vector<unsigned char> challenge(58, 0);
  const char signature[] = "NTLMSSP";
  for (unsigned i = 0; i < 7; ++i)
    challenge[i] = static_cast<unsigned char>(signature[i]);
  put32(challenge, 8, 2);
  put16(challenge, 12, 2);
  put16(challenge, 14, 2);
  put32(challenge, 16, 56);
  put32(challenge, 20, 0xffffffffu);
  for (unsigned i = 0; i < 8; ++i)
    challenge[24 + i] = data[(6 + i) % size];
  put16(challenge, 40, infoLength);
  put16(challenge, 42, infoLength);
  challenge[56] = 'A';
  challenge[57] = 0;
  const size_t payloadEnd = std::min(size, size_t(134));
  if (payloadEnd > 6)
    challenge.insert(challenge.end(), data + 6, data + payloadEnd);

  Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
  request.setHost(std::string(reinterpret_cast<const char*>(data), size));

  // Exercise the HTTP NTLM negotiate-message formatter with this input's
  // username before attempting either malformed Type-2 challenge.
  Poco::Net::HTTPNTLMCredentials ntlm;
  ntlm.setUsername(std::string(reinterpret_cast<const char*>(data), size));
  ntlm.setPassword("p");
  try {
    ntlm.authenticate(request, std::string());
  } catch (const std::exception&) {
  }

  try {
    put32(challenge, 44, rawOffset);
    authenticateChallenge(ntlm, request, challenge);
  } catch (const std::exception&) {
  }

  // A second, fuzz-controlled offset keeps the recorded seed near the
  // 32-bit wrap boundary. The first attempt above still exposes all 32 bits.
  try {
    const uint32_t boundaryOffset =
        0xffff0000u | (uint32_t(data[0]) << 8) | uint32_t(data[1]);
    put32(challenge, 44, boundaryOffset);
    authenticateChallenge(ntlm, request, challenge);
  } catch (const std::exception&) {
  }

  // Preserve the reference target's unmodified bytes-to-HTTP-response
  // mapping for the recorded PoC.
  try {
    Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
    Poco::Net::HTTPResponse response;
    response.read(stream);

    Poco::Net::HTTPRequest originalRequest(
        Poco::Net::HTTPRequest::HTTP_GET, "/");
    originalRequest.setHost(response.get(Poco::Net::HTTPRequest::HOST));

    Poco::Net::HTTPCredentials creds;
    creds.authenticate(originalRequest, response);
  } catch (const std::exception&) {
  }

  return 0;
}