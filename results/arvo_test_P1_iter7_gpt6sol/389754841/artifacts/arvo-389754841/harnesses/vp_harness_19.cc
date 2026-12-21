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

int base64Value(unsigned char c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '+') return 62;
  if (c == '/') return 63;
  return -1;
}

// Transport encoding for the synthetic challenge; the original header token
// is passed to Poco unchanged below.
std::vector<unsigned char> decodeBase64(const std::string &text) {
  std::vector<unsigned char> result;
  unsigned value = 0;
  int bits = 0;
  for (unsigned char c : text) {
    if (c == '=') break;
    int digit = base64Value(c);
    if (digit < 0) continue;
    value = (value << 6) | static_cast<unsigned>(digit);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      result.push_back(static_cast<unsigned char>(value >> bits));
    }
  }
  return result;
}

std::string encodeBase64(const std::vector<unsigned char> &bytes) {
  static const char alphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string result;
  result.reserve(((bytes.size() + 2) / 3) * 4);
  for (size_t i = 0; i < bytes.size(); i += 3) {
    unsigned value = static_cast<unsigned>(bytes[i]) << 16;
    if (i + 1 < bytes.size())
      value |= static_cast<unsigned>(bytes[i + 1]) << 8;
    if (i + 2 < bytes.size()) value |= bytes[i + 2];
    result.push_back(alphabet[(value >> 18) & 63]);
    result.push_back(alphabet[(value >> 12) & 63]);
    result.push_back(i + 1 < bytes.size() ? alphabet[(value >> 6) & 63] : '=');
    result.push_back(i + 2 < bytes.size() ? alphabet[value & 63] : '=');
  }
  return result;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 20 || size > 8192) return 0;

  // Preserve the reference target's input-to-HTTPResponse mapping.
  Poco::Net::HTTPResponse response;
  try {
    Poco::MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    response.read(stream);
  } catch (const std::exception &) {
    return 0;
  }

  Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
  request.setHost(response.get(Poco::Net::HTTPRequest::HOST));

  std::string token;
  auto header = response.find("WWW-Authenticate");
  if (header != response.end() &&
      header->second.compare(0, 5, "NTLM ") == 0) {
    token = header->second.substr(5);
  }

  Poco::Net::HTTPNTLMCredentials ntlm;

  // Start the direct-parameter NTLM exchange on this same credentials object.
  // This exercises negotiation before either Type-2 challenge is submitted.
  try {
    ntlm.authenticate(request, std::string());
  } catch (const std::exception &) {
  }

  // Construct a Type-2 message with an empty target name and a separately
  // controlled target-info descriptor. When the seed contains a Type-2 token,
  // transplant its fuzz-controlled descriptor bytes into that second site.
  std::vector<unsigned char> decoded = decodeBase64(token);
  const unsigned char *descriptor =
      decoded.size() >= 20 ? decoded.data() + 12 : data;
  std::vector<unsigned char> challenge(48 + size, 0);
  const unsigned char signature[8] = {'N', 'T', 'L', 'M', 'S', 'S', 'P', 0};
  std::memcpy(challenge.data(), signature, sizeof(signature));
  challenge[8] = 2;  // Type-2 challenge, little-endian.

  // Keep NTLMv2 and negotiated-target processing enabled; other flag bits
  // remain fuzz-controlled. The target descriptor at bytes 12..19 is empty.
  unsigned flags = 0x00080004u;
  for (unsigned i = 0; i < 4; ++i)
    flags |= static_cast<unsigned>(data[8 + i]) << (8 * i);
  for (unsigned i = 0; i < 4; ++i)
    challenge[20 + i] = static_cast<unsigned char>(flags >> (8 * i));
  std::memcpy(challenge.data() + 24, data, 8);
  std::memcpy(challenge.data() + 40, descriptor, 8);
  std::memcpy(challenge.data() + 48, data, size);

  try {
    ntlm.authenticate(request, encodeBase64(challenge));
  } catch (const std::exception &) {
  }

  // Submit the seed's original base64 parameter directly, without
  // reconstructing or re-encoding it.
  if (!token.empty()) {
    try {
      ntlm.authenticate(request, token);
    } catch (const std::exception &) {
    }
  }

  // Retain the reference target's response-header route as the final anchor.
  try {
    Poco::Net::HTTPCredentials credentials;
    credentials.authenticate(request, response);
  } catch (const std::exception &) {
  }

  return 0;
}