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

int base64Value(char c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '+') return 62;
  if (c == '/') return 63;
  return -1;
}

// Decode the HTTP token only to transplant its fuzzed descriptor fields into
// a Type-2 message with a harmless target and a target-info descriptor.
std::vector<unsigned char> decodeToken(const std::string& token) {
  std::vector<unsigned char> result;
  unsigned int bits = 0;
  int available = -8;
  for (char c : token) {
    if (c == '=') break;
    int value = base64Value(c);
    if (value < 0) continue;
    bits = (bits << 6) | static_cast<unsigned int>(value);
    available += 6;
    if (available >= 0) {
      result.push_back(static_cast<unsigned char>(bits >> available));
      available -= 8;
    }
  }
  return result;
}

std::string encodeToken(const std::vector<unsigned char>& bytes) {
  static const char alphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string result;
  result.reserve(((bytes.size() + 2) / 3) * 4);
  for (std::size_t i = 0; i < bytes.size(); i += 3) {
    unsigned int value = static_cast<unsigned int>(bytes[i]) << 16;
    if (i + 1 < bytes.size()) value |= static_cast<unsigned int>(bytes[i + 1]) << 8;
    if (i + 2 < bytes.size()) value |= bytes[i + 2];
    result.push_back(alphabet[(value >> 18) & 63]);
    result.push_back(alphabet[(value >> 12) & 63]);
    result.push_back(i + 1 < bytes.size() ? alphabet[(value >> 6) & 63] : '=');
    result.push_back(i + 2 < bytes.size() ? alphabet[value & 63] : '=');
  }
  return result;
}

template <class F>
void catchExceptions(const F& func) {
  try {
    func();
  } catch (const std::exception&) {
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size > 16384) return 0;

  std::string token;
  std::string host;
  catchExceptions([&] {
    Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
    Poco::Net::HTTPResponse response;
    response.read(stream);
    host = response.get(Poco::Net::HTTPRequest::HOST);
    auto header = response.find("WWW-Authenticate");
    if (header != response.end() && header->second.size() >= 5)
      token = header->second.substr(5);
  });

  // Exercise the negotiate-message mode with input-derived credentials before
  // either challenge call. This takes the formatNegotiateMessage route.
  catchExceptions([&] {
    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(host);
    Poco::Net::HTTPNTLMCredentials ntlm;
    if (size != 0) {
      ntlm.setUsername(std::string(
          reinterpret_cast<const char*>(data),
          std::min(size, static_cast<size_t>(128))));
    }
    ntlm.authenticate(request, std::string());
  });

  const std::vector<unsigned char> decoded = decodeToken(token);
  unsigned char length[2] = {};
  unsigned char offset[4] = {};
  if (decoded.size() >= 20) {
    // The seed's Type-2 target descriptor supplies the initial wrapping
    // values; mutations of the token can vary every bit of both fields.
    length[0] = decoded[12];
    length[1] = decoded[13];
    for (std::size_t i = 0; i < 4; ++i) offset[i] = decoded[16 + i];
  } else if (size >= 6) {
    length[0] = data[0];
    length[1] = data[1];
    for (std::size_t i = 0; i < 4; ++i) offset[i] = data[2 + i];
  }

  std::vector<unsigned char> challenge;
  const unsigned char signature[] = {'N', 'T', 'L', 'M', 'S', 'S', 'P', 0};
  challenge.insert(challenge.end(), signature, signature + sizeof(signature));
  challenge.insert(challenge.end(), {2, 0, 0, 0});  // Type 2.
  challenge.insert(challenge.end(), 8, 0);          // Empty, in-bounds target.
  challenge.insert(challenge.end(), {4, 0, 8, 0});  // TARGET | NTLM2_KEY.
  for (std::size_t i = 0; i < 8; ++i)
    challenge.push_back(i < size ? data[i] : 0);
  challenge.insert(challenge.end(), 8, 0);  // Reserved.
  challenge.push_back(length[0]);
  challenge.push_back(length[1]);
  challenge.push_back(length[0]);  // Target-info allocated length.
  challenge.push_back(length[1]);
  challenge.insert(challenge.end(), offset, offset + 4);
  if (size != 0) challenge.insert(challenge.end(), data, data + size);

  // First submit the scaffolded challenge: its target descriptor cannot
  // fault, leaving the fuzzed target-info descriptor as the range under test.
  catchExceptions([&] {
    std::string wire = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM ";
    wire += encodeToken(challenge);
    wire += "\r\n\r\n";
    Poco::MemoryInputStream stream(wire.data(), wire.size());
    Poco::Net::HTTPResponse response;
    response.read(stream);

    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(host);
    Poco::Net::HTTPCredentials creds;
    creds.authenticate(request, response);
  });

  // Preserve the reference harness's original bytes-to-API mapping for the
  // recorded PoC, after the sibling route has run.
  catchExceptions([&] {
    Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
    Poco::Net::HTTPResponse response;
    response.read(stream);

    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Poco::Net::HTTPRequest::HOST));

    Poco::Net::HTTPCredentials creds;
    creds.authenticate(request, response);
  });

  return 0;
}