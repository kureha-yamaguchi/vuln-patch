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
#include "Poco/Net/NTLMCredentials.h"

using namespace Poco;

template <class F>
static void catchExceptions(const F &func) {
  try {
    func();
  } catch (const std::exception &) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) return 0;

  // Treat the raw input as a base64-ish NTLM challenge token. We keep the
  // bytes-to-API mapping simple: the whole input is the base64 string that
  // would otherwise be the WWW-Authenticate "NTLM <token>" argument.
  std::string base64(reinterpret_cast<const char *>(data), size);

  // Route 1 (NEW, direct): decode base64 then drive parseChallengeMessage
  // directly, bypassing the HTTP header parsing path the existing harnesses
  // use. This exercises fromBase64 -> parseChallengeMessage -> readBufferDesc
  // -> (TextConverter::convert / string::assign) with attacker-controlled
  // offsets/lengths.
  catchExceptions([&] {
    std::vector<unsigned char> buffer = Net::NTLMCredentials::fromBase64(base64);
    if (buffer.empty()) return;

    Net::NTLMCredentials::ChallengeMessage challengeMsg;
    bool ok = Net::NTLMCredentials::parseChallengeMessage(
        &buffer[0], buffer.size(), challengeMsg);

    if (ok) {
      // Drive the parsed state deeper through NTLM response formatting -
      // these are uncovered public entry points that consume the fields
      // (target, targetInfo, challenge) that parseChallengeMessage filled
      // from attacker data.
      std::string username = "user";
      std::string domain;
      Net::NTLMCredentials::splitUsername("DOMAIN\\user", username, domain);

      Net::NTLMCredentials::AuthenticateMessage authenticateMsg;
      authenticateMsg.flags = challengeMsg.flags;
      authenticateMsg.target = challengeMsg.target;
      authenticateMsg.username = username;

      std::vector<unsigned char> lmNonce = Net::NTLMCredentials::createNonce();
      std::vector<unsigned char> ntlmNonce = Net::NTLMCredentials::createNonce();
      Poco::UInt64 timestamp = Net::NTLMCredentials::createTimestamp();

      std::vector<unsigned char> ntlm2Hash =
          Net::NTLMCredentials::createNTLMv2Hash(username, challengeMsg.target,
                                                 "password");

      authenticateMsg.lmResponse = Net::NTLMCredentials::createLMv2Response(
          ntlm2Hash, challengeMsg.challenge, lmNonce);
      authenticateMsg.ntlmResponse = Net::NTLMCredentials::createNTLMv2Response(
          ntlm2Hash, challengeMsg.challenge, ntlmNonce, challengeMsg.targetInfo,
          timestamp);

      std::vector<unsigned char> authenticateBuf =
          Net::NTLMCredentials::formatAuthenticateMessage(authenticateMsg);

      // Round-trip oracle: base64 of a non-empty buffer must decode back to
      // the same bytes. A correct toBase64/fromBase64 pair is involutive.
      std::string b64 = Net::NTLMCredentials::toBase64(authenticateBuf);
      std::vector<unsigned char> roundtrip =
          Net::NTLMCredentials::fromBase64(b64);
      if (roundtrip != authenticateBuf) {
        fprintf(stderr,
                "[oracle:ntlm-base64-roundtrip] toBase64/fromBase64 of "
                "formatted authenticate message is not involutive\n");
        std::abort();
      }
    }
  });

  // Route 2 (NEW anchor variant): also feed a mutated/truncated buffer that
  // skips base64 and is used raw as the challenge bytes. This lets mutations
  // craft NTLM binary structures directly, hitting parseChallengeMessage's
  // offset/length arithmetic without needing valid base64.
  catchExceptions([&] {
    if (size < 12) return;
    Net::NTLMCredentials::ChallengeMessage challengeMsg;
    Net::NTLMCredentials::parseChallengeMessage(
        reinterpret_cast<const unsigned char *>(data), size, challengeMsg);
  });

  return 0;
}