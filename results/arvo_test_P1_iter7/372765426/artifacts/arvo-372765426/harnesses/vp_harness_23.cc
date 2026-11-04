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

#include "Poco/Net/NTLMCredentials.h"

using namespace Poco;

template <class F>
static void catchExceptions(const F &func) {
  try {
    func();
  } catch (const std::exception &) {
  }
}

// NTLM challenge signature "NTLMSSP\0" + message type 2.
static const unsigned char kSig[8] = {'N','T','L','M','S','S','P',0};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ---------------------------------------------------------------------------
  // Route H4: build a NTLM challenge IN THE HARNESS, let the library's OWN
  // parseChallengeMessage size/validate it (we never lie about buffer size),
  // then drive the PARSED ChallengeMessage through the response-generation
  // siblings createNTLMv2Hash / createLMv2Response / createNTLMv2Response /
  // formatAuthenticateMessage / toBase64 — entry points no accepted harness
  // exercises as a correct-usage sequence. These later TextConverter calls on
  // challengeMsg.target consume a length established by the (possibly-bypassed)
  // descriptor validation, giving a second decode-OOB site distinct from the
  // PoC's first convert call.
  //
  // We carve the attacker-controlled descriptor fields (target offset/length,
  // targetInfo offset/length, flags) explicitly from the fuzz bytes and leave
  // them UNCLAMPED, so the fuzzer freely explores the offset+length arithmetic.
  // Crucially, the buffer we hand the library and the `size` we pass are always
  // mutually consistent: the buffer is exactly `challenge.size()` bytes, so any
  // out-of-bounds read is the library trusting its own descriptor math, not the
  // harness mis-sizing anything.
  // ---------------------------------------------------------------------------

  // Need enough bytes to parameterise the descriptors and still leave payload.
  if (size < 16) {
    // Fall back to the generic HTTP path so short inputs still do work and the
    // recorded PoC (which is 60 bytes, so takes the branch below) is unaffected.
    NullOutputStream null0;
    catchExceptions([&] {
      MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
      Net::HTTPResponse response;
      response.read(stream);
      Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
      request.setHost(response.get(Net::HTTPRequest::HOST, "example.com"));
      Net::HTTPCredentials creds;
      creds.authenticate(request, response);
    });
    return 0;
  }

  // Carve controlling fields from the first bytes.
  uint32_t flags =
      (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
      ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
  uint16_t tgtLen = (uint16_t)data[4] | ((uint16_t)data[5] << 8);
  uint16_t tgtMax = (uint16_t)data[6] | ((uint16_t)data[7] << 8);
  uint32_t tgtOff =
      (uint32_t)data[8] | ((uint32_t)data[9] << 8) |
      ((uint32_t)data[10] << 16) | ((uint32_t)data[11] << 24);
  uint16_t tiLen = (uint16_t)data[12] | ((uint16_t)data[13] << 8);
  uint16_t tiMax = (uint16_t)data[14] | ((uint16_t)data[15] << 8);

  // targetInfo offset also comes from the payload if available.
  uint32_t tiOff = 0;
  if (size >= 20) {
    tiOff = (uint32_t)data[16] | ((uint32_t)data[17] << 8) |
            ((uint32_t)data[18] << 16) | ((uint32_t)data[19] << 24);
  }

  const uint8_t *payload = data + 16;
  size_t payloadLen = size - 16;

  // Build a well-formed-at-the-header challenge whose descriptor VALUE fields
  // are attacker-controlled. Layout (little-endian):
  //   [0..7]   "NTLMSSP\0"
  //   [8..11]  type = 2
  //   [12..13] target length
  //   [14..15] target max length
  //   [16..19] target offset
  //   [20..23] flags
  //   [24..31] challenge (8 bytes)
  //   [32..39] reserved/context (8 bytes, read when NEGOTIATE_TARGET set)
  //   [40..41] targetInfo length
  //   [42..43] targetInfo max length
  //   [44..47] targetInfo offset
  //   [48..]   payload bytes (real backing data)
  std::vector<unsigned char> challenge;
  auto put8 = [&](const unsigned char *p, size_t n) {
    challenge.insert(challenge.end(), p, p + n);
  };
  auto put16 = [&](uint16_t v) {
    challenge.push_back((unsigned char)(v & 0xff));
    challenge.push_back((unsigned char)((v >> 8) & 0xff));
  };
  auto put32 = [&](uint32_t v) {
    challenge.push_back((unsigned char)(v & 0xff));
    challenge.push_back((unsigned char)((v >> 8) & 0xff));
    challenge.push_back((unsigned char)((v >> 16) & 0xff));
    challenge.push_back((unsigned char)((v >> 24) & 0xff));
  };

  put8(kSig, 8);          // signature
  put32(2);               // NTLM_MESSAGE_TYPE_CHALLENGE
  put16(tgtLen);          // target length   (unclamped)
  put16(tgtMax);          // target max len
  put32(tgtOff);          // target offset   (unclamped)
  put32(flags);           // flags           (unclamped - may set UNICODE/TARGET/NTLM2)
  put8(kSig, 8);          // 8 challenge bytes (reuse sig bytes as filler)
  put32(0); put32(0);     // reserved/context 8 bytes
  put16(tiLen);           // targetInfo length (unclamped)
  put16(tiMax);           // targetInfo max len
  put32(tiOff);           // targetInfo offset (unclamped)

  // Append the real payload so the buffer has actual backing bytes that valid
  // descriptor offsets could legitimately point into.
  put8(payload, payloadLen);

  // The buffer and the size we hand the library are IDENTICAL and consistent.
  const unsigned char *buf = challenge.data();
  const std::size_t bufSize = challenge.size();

  // Route H4 proper: parse, then run response generation on the parsed result.
  catchExceptions([&] {
    Net::NTLMCredentials::ChallengeMessage challengeMsg;
    bool ok = Net::NTLMCredentials::parseChallengeMessage(buf, bufSize, challengeMsg);
    if (!ok) return;

    // Drive the parsed (attacker-shaped) target/targetInfo through the later
    // TextConverter-backed response path — the H4 siblings.
    std::string username = "user";
    std::string password = "pass";

    std::vector<unsigned char> ntlm2Hash =
        Net::NTLMCredentials::createNTLMv2Hash(username, challengeMsg.target, password);

    std::vector<unsigned char> lmNonce = Net::NTLMCredentials::createNonce();
    std::vector<unsigned char> ntlmNonce = Net::NTLMCredentials::createNonce();
    Poco::UInt64 ts = Net::NTLMCredentials::createTimestamp();

    std::vector<unsigned char> lmResp = Net::NTLMCredentials::createLMv2Response(
        ntlm2Hash, challengeMsg.challenge, lmNonce);

    std::vector<unsigned char> ntlmResp = Net::NTLMCredentials::createNTLMv2Response(
        ntlm2Hash, challengeMsg.challenge, ntlmNonce, challengeMsg.targetInfo, ts);

    Net::NTLMCredentials::AuthenticateMessage authMsg;
    authMsg.flags = challengeMsg.flags;
    authMsg.target = challengeMsg.target;
    authMsg.username = username;
    authMsg.lmResponse = lmResp;
    authMsg.ntlmResponse = ntlmResp;

    std::vector<unsigned char> out = Net::NTLMCredentials::formatAuthenticateMessage(authMsg);
    std::string b64 = Net::NTLMCredentials::toBase64(out);

    // ---- metamorphic oracle (correct for ANY implementation) ----------------
    // formatNegotiateMessage/toBase64 round-trip: a base64 of a non-empty
    // buffer must itself be non-empty, and re-decoding it must reproduce the
    // exact bytes. A fix that corrupts length handling would break this.
    if (!out.empty()) {
      if (b64.empty()) {
        fprintf(stderr, "[oracle:b64-empty] non-empty buffer produced empty base64\n");
        std::abort();
      }
      std::vector<unsigned char> back = Net::NTLMCredentials::fromBase64(b64);
      if (back != out) {
        fprintf(stderr, "[oracle:b64-roundtrip] fromBase64(toBase64(x)) != x (%zu vs %zu)\n",
                back.size(), out.size());
        std::abort();
      }
    }
  });

  return 0;
}