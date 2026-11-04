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

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

using namespace Poco;

template <class F>
static void catchExceptions(const F &func) {
  try {
    func();
  } catch (const std::exception &) {
  }
}

// Little-endian store helpers for building the NTLM type-2 challenge container.
static void put16(std::vector<unsigned char>& v, Poco::UInt16 x) {
  v.push_back((unsigned char)(x & 0xff));
  v.push_back((unsigned char)((x >> 8) & 0xff));
}
static void put32(std::vector<unsigned char>& v, Poco::UInt32 x) {
  v.push_back((unsigned char)(x & 0xff));
  v.push_back((unsigned char)((x >> 8) & 0xff));
  v.push_back((unsigned char)((x >> 16) & 0xff));
  v.push_back((unsigned char)((x >> 24) & 0xff));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  NullOutputStream null;

  // ---------------------------------------------------------------------------
  // NEW ROUTE: build a well-formed NTLM type-2 challenge container ourselves,
  // carving the attacker-controlled BufferDesc fields (targetDesc.offset/length
  // and targetInfoDesc.offset/length) and the message flags directly from the
  // fuzz bytes, then drive it through the SAME parseChallengeMessage root-cause
  // site both via the direct public API and via the HTTP authenticate path.
  //
  // Unlike the reference harness this starts inside the NTLM challenge dialect
  // instead of hoping the parser discovers it, and it deliberately exercises
  // the NEGOTIATE_TARGET branch (targetInfoDesc path), which the HTTP-focused
  // fix likely did not harden.
  // ---------------------------------------------------------------------------
  if (size >= 16) {
    // Carve controlling fields; give libFuzzer the whole range, no clamping.
    Poco::UInt16 targetLen   = (Poco::UInt16)(data[0] | (data[1] << 8));
    Poco::UInt32 targetOff   = (Poco::UInt32)(data[2] | (data[3] << 8) |
                                              (data[4] << 16) | (data[5] << 24));
    Poco::UInt16 tiLen       = (Poco::UInt16)(data[6] | (data[7] << 8));
    Poco::UInt32 tiOff       = (Poco::UInt32)(data[8] | (data[9] << 8) |
                                              (data[10] << 16) | (data[11] << 24));
    Poco::UInt32 flags       = (Poco::UInt32)(data[12] | (data[13] << 8) |
                                              (data[14] << 16) | (data[15] << 24));

    // Remaining bytes become the trailing payload the descriptors may point at.
    const uint8_t* payload = data + 16;
    size_t payloadLen = size - 16;

    // Flags that select the UTF-16 decode / targetInfo-parse paths. We OR in the
    // bits that steer execution into the vulnerable branches while still letting
    // the fuzzer flip the rest via the carved `flags` value.
    const Poco::UInt32 NEGOTIATE_UNICODE = 0x00000001;
    const Poco::UInt32 NEGOTIATE_TARGET  = 0x00000004;
    Poco::UInt32 msgFlags = flags | NEGOTIATE_UNICODE | NEGOTIATE_TARGET;

    catchExceptions([&] {
      std::vector<unsigned char> challenge;

      // Signature "NTLMSSP\0"
      static const char sig[8] = {'N','T','L','M','S','S','P','\0'};
      for (int i = 0; i < 8; ++i) challenge.push_back((unsigned char)sig[i]);

      // Message type = 2 (CHALLENGE)
      put32(challenge, 2);

      // targetDesc: length, maxLength (mirror length), offset — attacker-controlled
      put16(challenge, targetLen);
      put16(challenge, targetLen);
      put32(challenge, targetOff);

      // flags
      put32(challenge, msgFlags);

      // 8-byte server challenge
      for (int i = 0; i < 8; ++i)
        challenge.push_back(payloadLen > (size_t)i ? payload[i] : 0);

      // When NEGOTIATE_TARGET is set, parseChallengeMessage reads an 8-byte
      // reserved field then a second BufferDesc (targetInfo).
      put32(challenge, 0);  // reserved low
      put32(challenge, 0);  // reserved high

      // targetInfoDesc: length, maxLength, offset — attacker-controlled
      put16(challenge, tiLen);
      put16(challenge, tiLen);
      put32(challenge, tiOff);

      // Append fuzz payload so descriptors can legitimately or illegitimately
      // index into the trailing region.
      challenge.insert(challenge.end(), payload, payload + payloadLen);

      // Route A: direct public parse API, same root-cause site as the PoC but
      // reached with the NEGOTIATE_TARGET branch active (targetInfo path, H1-style)
      // and both offset/length ranges fully fuzzer-controlled.
      Net::NTLMCredentials::ChallengeMessage msg;
      Net::NTLMCredentials::parseChallengeMessage(
          &challenge[0], challenge.size(), msg);

      // Route B: feed the SAME crafted challenge through the HTTP authenticate
      // path (createNTLMMessage -> parseChallengeMessage) using the public
      // base64 round-trip, which is how a real server challenge arrives.
      std::string b64 = Net::NTLMCredentials::toBase64(challenge);

      Net::HTTPResponse response(Net::HTTPResponse::HTTP_UNAUTHORIZED, "x");
      response.add(Net::HTTPAuthenticationParams::WWW_AUTHENTICATE,
                   std::string("NTLM ") + b64);

      Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
      request.setHost("example.com");

      Net::HTTPCredentials creds("DOMAIN\\user", "password");
      creds.authenticate(request, response);
    });
  }

  // ---------------------------------------------------------------------------
  // Keep the reference harness's generic HTTP response route too, so mutations
  // of the recorded PoC (a WWW-Authenticate: NTLM header) still reach the
  // anchored crash site exactly as before.
  // ---------------------------------------------------------------------------
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Net::HTTPRequest::HOST, "example.com"));

    Net::HTTPCredentials creds("DOMAIN\\user", "password");
    creds.authenticate(request, response);
  });

  return 0;
}