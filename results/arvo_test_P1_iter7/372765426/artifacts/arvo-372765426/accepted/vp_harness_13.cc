#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "Poco/MemoryStream.h"
#include "Poco/Net/HTTPCredentials.h"
#include "Poco/Net/HTTPRequest.h"
#include "Poco/Net/HTTPResponse.h"
#include "Poco/NullStream.h"
#include "Poco/Net/NTLMCredentials.h"

using namespace Poco;

template <class F>
static void catchExceptions(const F &func) {
  try {
    func();
  } catch (const std::exception &) {
  } catch (...) {
  }
}

// Little-endian helpers for building a raw NTLM type-2 challenge message.
static void put16(std::vector<unsigned char> &v, uint16_t x) {
  v.push_back((unsigned char)(x & 0xff));
  v.push_back((unsigned char)((x >> 8) & 0xff));
}
static void put32(std::vector<unsigned char> &v, uint32_t x) {
  v.push_back((unsigned char)(x & 0xff));
  v.push_back((unsigned char)((x >> 8) & 0xff));
  v.push_back((unsigned char)((x >> 16) & 0xff));
  v.push_back((unsigned char)((x >> 24) & 0xff));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Route A (anchor-compatible): drive the raw bytes straight through the
  // HTTP credentials path exactly like the reference harness, so the recorded
  // PoC still reaches parseChallengeMessage/queryConvert.
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Net::HTTPRequest::HOST, ""));

    Net::HTTPCredentials creds;
    creds.authenticate(request, response);
  });

  // Route B (new route): construct a raw NTLM type-2 challenge IN THE HARNESS
  // from the fuzz bytes and drive it directly through the lower-level
  // NTLMCredentials public API that the HTTP path only reaches indirectly.
  // This carves the attacker-controlled BufferDesc offset/length fields
  // explicitly and feeds them to parseChallengeMessage with no clamping,
  // then continues into the response-generation chain
  // (createNTLMv2Hash / createLMv2Response / createNTLMv2Response /
  //  toBase64 / formatAuthenticateMessage) which re-run TextConverter on the
  // possibly mis-sized target/targetInfo buffers.
  if (size >= 16) {
    catchExceptions([&] {
      // Carve controlling fields directly from the fuzz input.
      uint16_t targetLen    = (uint16_t)(data[0] | (data[1] << 8));
      uint16_t targetOff    = (uint16_t)(data[2] | (data[3] << 8));
      uint32_t flags        = (uint32_t)(data[4] | (data[5] << 8) |
                                         (data[6] << 16) | (data[7] << 24));
      uint16_t tiLen        = (uint16_t)(data[8] | (data[9] << 8));
      uint16_t tiOff        = (uint16_t)(data[10] | (data[11] << 8));

      std::vector<unsigned char> msg;
      // Signature "NTLMSSP\0"
      const char *sig = "NTLMSSP";
      for (int i = 0; i < 7; ++i) msg.push_back((unsigned char)sig[i]);
      msg.push_back(0);
      // Type 2 (CHALLENGE)
      put32(msg, 2);
      // Target BufferDesc: length, maxLength (reserved), offset
      put16(msg, targetLen);
      put16(msg, (uint16_t)(data[12] | (data[13] << 8)));  // reserved/maxlen
      put32(msg, targetOff);
      // flags
      put32(msg, flags);
      // 8-byte challenge
      for (int i = 0; i < 8; ++i)
        msg.push_back(data[(14 + i) % size]);

      if (flags & Net::NTLMCredentials::NTLM_FLAG_NEGOTIATE_TARGET) {
        // 8-byte reserved context
        for (int i = 0; i < 8; ++i) msg.push_back(0);
        // targetInfo BufferDesc
        put16(msg, tiLen);
        put16(msg, (uint16_t)(data[14] | (data[15] << 8)));  // reserved
        put32(msg, tiOff);
      }

      // Append the remaining fuzz bytes as trailing payload, so the decoder
      // may read real heap data (and also so offsets within range hit it).
      for (size_t i = 16; i < size; ++i) msg.push_back(data[i]);

      // Round-trip through the project's own base64 helpers so we exercise
      // toBase64/fromBase64 and feed parseChallengeMessage the same way the
      // HTTP path does (fromBase64 output buffer).
      std::string b64 = Net::NTLMCredentials::toBase64(msg);
      std::vector<unsigned char> buffer = Net::NTLMCredentials::fromBase64(b64);
      if (buffer.empty()) return;

      Net::NTLMCredentials::ChallengeMessage challengeMsg;
      bool ok = Net::NTLMCredentials::parseChallengeMessage(
          &buffer[0], buffer.size(), challengeMsg);

      if (ok) {
        // Continue into the response-generation chain, which re-consumes
        // challengeMsg.target / challengeMsg.targetInfo through TextConverter.
        std::string username;
        std::string domain;
        Net::NTLMCredentials::splitUsername("user@domain", username, domain);

        std::vector<unsigned char> lmNonce =
            Net::NTLMCredentials::createNonce();
        std::vector<unsigned char> ntlmNonce =
            Net::NTLMCredentials::createNonce();
        Poco::UInt64 ts = Net::NTLMCredentials::createTimestamp();

        std::vector<unsigned char> ntlm2Hash =
            Net::NTLMCredentials::createNTLMv2Hash(username, challengeMsg.target,
                                                   "password");

        std::vector<unsigned char> lm =
            Net::NTLMCredentials::createLMv2Response(
                ntlm2Hash, challengeMsg.challenge, lmNonce);

        std::vector<unsigned char> ntlm =
            Net::NTLMCredentials::createNTLMv2Response(
                ntlm2Hash, challengeMsg.challenge, ntlmNonce,
                challengeMsg.targetInfo, ts);

        Net::NTLMCredentials::AuthenticateMessage authMsg;
        authMsg.flags = challengeMsg.flags;
        authMsg.target = challengeMsg.target;
        authMsg.username = username;
        authMsg.lmResponse = lm;
        authMsg.ntlmResponse = ntlm;

        std::vector<unsigned char> out =
            Net::NTLMCredentials::formatAuthenticateMessage(authMsg);
        std::string finalB64 = Net::NTLMCredentials::toBase64(out);
        (void)finalB64;
      }
    });
  }

  return 0;
}