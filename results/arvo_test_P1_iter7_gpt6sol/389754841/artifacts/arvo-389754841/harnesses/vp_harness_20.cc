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

template <class F>
void catchExceptions(const F& func) {
  try {
    func();
  } catch (const std::exception&) {
  }
}

uint32_t read32(const uint8_t* p) {
  return uint32_t(p[0]) | (uint32_t(p[1]) << 8) |
         (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

void write32(std::vector<unsigned char>& out, size_t pos, uint32_t value) {
  for (unsigned i = 0; i < 4; ++i)
    out[pos + i] = static_cast<unsigned char>(value >> (8 * i));
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 20 || size > 4096) return 0;

  Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
  request.setHost("localhost");

  Poco::Net::HTTPNTLMCredentials ntlm;
  ntlm.setHost("localhost");
  ntlm.setUsername(std::string(
      reinterpret_cast<const char*>(data), std::min(size, size_t(32))));
  ntlm.setPassword("fuzz");

  // Exercise the direct API's negotiation mode before submitting a challenge.
  // This reaches the NTLM message formatter and username splitting, rather
  // than starting at the response-header authentication path.
  catchExceptions([&] { ntlm.authenticate(request, std::string()); });

  // Construct a Type-2 challenge for that same direct API. Both descriptors
  // retain full-width, fuzz-controlled offsets and lengths.
  std::vector<unsigned char> challenge(48, 0);
  const unsigned char signature[8] = {'N', 'T', 'L', 'M', 'S', 'S', 'P', 0};
  std::copy(signature, signature + 8, challenge.begin());
  write32(challenge, 8, 2);

  challenge[12] = data[0];
  challenge[13] = data[1];
  challenge[14] = data[2];
  challenge[15] = data[3];
  write32(challenge, 16, read32(data + 4));

  const uint32_t flags =
      read32(data + 8) |
      Poco::Net::NTLMCredentials::NTLM_FLAG_NEGOTIATE_TARGET |
      Poco::Net::NTLMCredentials::NTLM_FLAG_NEGOTIATE_NTLM2_KEY;
  write32(challenge, 20, flags);
  std::copy(data + 12, data + 20, challenge.begin() + 24);

  challenge[40] = data[12];
  challenge[41] = data[13];
  challenge[42] = data[14];
  challenge[43] = data[15];
  write32(challenge, 44, read32(data + 16));
  challenge.insert(challenge.end(), data, data + size);

  catchExceptions([&] {
    ntlm.authenticate(
        request, Poco::Net::NTLMCredentials::toBase64(challenge));
  });

  // Preserve the recorded PoC's bytes-to-HTTPResponse mapping. Submit its
  // extracted token through the direct authentication-parameter overload,
  // without passing the response to HTTPCredentials::authenticate.
  catchExceptions([&] {
    Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
    Poco::Net::HTTPResponse response;
    response.read(stream);

    auto header = response.find("WWW-Authenticate");
    if (header == response.end() ||
        header->second.compare(0, 5, "NTLM ") != 0)
      return;

    Poco::Net::HTTPRequest directRequest(
        Poco::Net::HTTPRequest::HTTP_GET, "/");
    directRequest.setHost(response.get(Poco::Net::HTTPRequest::HOST));
    ntlm.authenticate(directRequest, header->second.substr(5));
  });

  return 0;
}