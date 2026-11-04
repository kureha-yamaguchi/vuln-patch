#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "Poco/MemoryStream.h"
#include "Poco/Net/EscapeHTMLStream.h"
#include "Poco/Net/HTMLForm.h"
#include "Poco/Net/HTTPCredentials.h"
#include "Poco/Net/HTTPRequest.h"
#include "Poco/Net/HTTPResponse.h"
#include "Poco/Net/OAuth10Credentials.h"
#include "Poco/Net/OAuth20Credentials.h"
#include "Poco/NullStream.h"

// NTLMCredentials declares toBase64 / parseChallengeMessage; pull in the header.
#include "Poco/Net/NTLMCredentials.h"

using namespace Poco;

template <class F>
static void catchExceptions(const F &func) {
  try {
    func();
  } catch (const std::exception &) {
  }
}

// Little-endian helpers for assembling the raw NTLM challenge.
static void put32(std::vector<unsigned char> &v, Poco::UInt32 x) {
  v.push_back((unsigned char)(x & 0xff));
  v.push_back((unsigned char)((x >> 8) & 0xff));
  v.push_back((unsigned char)((x >> 16) & 0xff));
  v.push_back((unsigned char)((x >> 24) & 0xff));
}
static void put16(std::vector<unsigned char> &v, Poco::UInt16 x) {
  v.push_back((unsigned char)(x & 0xff));
  v.push_back((unsigned char)((x >> 8) & 0xff));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // We need at least enough bytes to fill our controlled dwords.
  // Carve: 4x UInt16 (targetDesc len/maxlen, targetInfo len/maxlen)
  //        + 2x UInt32 (targetDesc offset, targetInfo offset)
  //        + 1 flags-selector byte + the remaining bytes as challenge body.
  if (size < 17) return 0;

  size_t pos = 0;
  auto rd16 = [&](void) -> Poco::UInt16 {
    Poco::UInt16 v = (Poco::UInt16)(data[pos] | (data[pos + 1] << 8));
    pos += 2;
    return v;
  };
  auto rd32 = [&](void) -> Poco::UInt32 {
    Poco::UInt32 v = (Poco::UInt32)data[pos] | ((Poco::UInt32)data[pos + 1] << 8) |
                     ((Poco::UInt32)data[pos + 2] << 16) |
                     ((Poco::UInt32)data[pos + 3] << 24);
    pos += 4;
    return v;
  };

  // Attacker-controlled BufferDesc fields (NOT clamped to safe values).
  Poco::UInt16 targetLen = rd16();
  Poco::UInt16 targetMaxLen = rd16();
  Poco::UInt32 targetOffset = rd32();
  Poco::UInt16 tiLen = rd16();
  Poco::UInt16 tiMaxLen = rd16();
  Poco::UInt32 tiOffset = rd32();
  unsigned char flagSel = data[pos++];

  // Remaining bytes become the raw challenge payload tail.
  const uint8_t *body = data + pos;
  size_t bodyLen = size - pos;

  // Assemble the raw NTLM type-2 (challenge) message exactly how
  // parseChallengeMessage reads it:
  //   "NTLMSSP\0" (8)  type=2 (4)
  //   targetDesc: len(2) maxlen(2) offset(4)
  //   flags(4)  challenge(8)
  //   [reserved(8) + targetInfoDesc(8)] only when NEGOTIATE_TARGET set
  std::vector<unsigned char> raw;
  const char sig[8] = {'N', 'T', 'L', 'M', 'S', 'S', 'P', '\0'};
  raw.insert(raw.end(), sig, sig + 8);
  put32(raw, 2u); // NTLM_MESSAGE_TYPE_CHALLENGE

  // targetDesc (fuzzer-owned offset/length -> drives the overflow-prone check)
  put16(raw, targetLen);
  put16(raw, targetMaxLen);
  put32(raw, targetOffset);

  // Flags: force NEGOTIATE_TARGET + NTLM2_KEY so we reach the targetInfo assign;
  // optionally fold in NEGOTIATE_UNICODE from the selector byte to exercise the
  // sibling convert() read primitive as well.
  const Poco::UInt32 NEGOTIATE_UNICODE = 0x00000001;
  const Poco::UInt32 NEGOTIATE_TARGET = 0x00000004;
  const Poco::UInt32 NTLM2_KEY = 0x00080000;
  Poco::UInt32 flags = NEGOTIATE_TARGET | NTLM2_KEY;
  if (flagSel & 0x01) flags |= NEGOTIATE_UNICODE;
  // Let the fuzzer stir extra high bits from the selector too.
  flags |= ((Poco::UInt32)(flagSel & 0xF0)) << 24;
  put32(raw, flags);

  // 8-byte server challenge.
  for (int i = 0; i < 8; ++i) raw.push_back(0x41);

  // reserved(8) consumed when NEGOTIATE_TARGET set.
  for (int i = 0; i < 8; ++i) raw.push_back(0x00);

  // targetInfoDesc (fuzzer-owned offset/length -> the H1 sibling site).
  put16(raw, tiLen);
  put16(raw, tiMaxLen);
  put32(raw, tiOffset);

  // Append the fuzzed body so in-range offsets can still land on real data
  // and mutations can explore the valid-ish region too.
  raw.insert(raw.end(), body, body + bodyLen);

  // --- NEW ROUTE: encode the raw challenge with the library's own base64,
  //     a function not exercised by the accepted set. ---
  std::string b64;
  catchExceptions([&] { b64 = Net::NTLMCredentials::toBase64(raw); });
  if (b64.empty()) return 0;

  // Build an HTTP response carrying the crafted NTLM challenge, then drive it
  // through the full public dispatch chain:
  //   HTTPCredentials::authenticate -> HTTPNTLMCredentials::authenticate
  //     -> createNTLMMessage -> fromBase64 -> parseChallengeMessage
  catchExceptions([&] {
    std::string respText =
        "HTTP/1.1 401 Unauthorized\r\n"
        "WWW-Authenticate: NTLM " + b64 + "\r\n"
        "Host: example.com\r\n"
        "\r\n";

    MemoryInputStream stream(respText.data(), respText.size());
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost("example.com");

    Net::HTTPCredentials creds;
    creds.setUsername("user");
    creds.setPassword("pass");
    creds.authenticate(request, response);
  });

  // Also drive the SAME crafted base64 through the proxy dispatch path, which
  // reaches the identical parseChallengeMessage via a different public entry.
  catchExceptions([&] {
    std::string respText =
        "HTTP/1.1 407 Proxy Authentication Required\r\n"
        "Proxy-Authenticate: NTLM " + b64 + "\r\n"
        "Host: example.com\r\n"
        "\r\n";

    MemoryInputStream stream(respText.data(), respText.size());
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost("example.com");

    Net::HTTPCredentials creds;
    creds.setUsername("user");
    creds.setPassword("pass");
    creds.proxyAuthenticate(request, response);
  });

  return 0;
}