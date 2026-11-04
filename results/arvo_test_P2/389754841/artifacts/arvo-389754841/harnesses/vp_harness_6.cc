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
#include "Poco/Net/HTTPAuthenticationParams.h"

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

static void driveChallenge(const std::string &authParams,
                           const std::string &userAndDomain,
                           const std::string &password) {
  if (authParams.empty()) return;
  std::vector<unsigned char> buffer = Net::NTLMCredentials::fromBase64(authParams);
  if (buffer.empty()) return;

  // New route work done BEFORE the parse: user hashing / nonces / timestamp.
  std::string username;
  std::string domain;
  Net::NTLMCredentials::splitUsername(userAndDomain, username, domain);
  std::vector<unsigned char> lmNonce = Net::NTLMCredentials::createNonce();
  std::vector<unsigned char> ntlmNonce = Net::NTLMCredentials::createNonce();
  Poco::UInt64 timestamp = Net::NTLMCredentials::createTimestamp();
  std::vector<unsigned char> preHash =
      Net::NTLMCredentials::createNTLMv2Hash(username, domain, password);
  (void)preHash;

  Net::NTLMCredentials::ChallengeMessage challengeMsg;
  if (!Net::NTLMCredentials::parseChallengeMessage(&buffer[0], buffer.size(), challengeMsg))
    return;

  // Oracle: anything extracted must be a sub-range of the input buffer.
  if (challengeMsg.targetInfo.size() > buffer.size()) {
    fprintf(stderr, "[oracle:ntlm-targetinfo-size] targetInfo %zu > buffer %zu\n",
            challengeMsg.targetInfo.size(), buffer.size());
    std::abort();
  }
  if (!(challengeMsg.flags & Net::NTLMCredentials::NTLM_FLAG_NEGOTIATE_UNICODE) &&
      challengeMsg.target.size() > buffer.size()) {
    fprintf(stderr, "[oracle:ntlm-target-size] target %zu > buffer %zu\n",
            challengeMsg.target.size(), buffer.size());
    std::abort();
  }
  if (challengeMsg.challenge.size() != 8) {
    fprintf(stderr, "[oracle:ntlm-challenge-size] challenge size %zu\n",
            challengeMsg.challenge.size());
    std::abort();
  }

  std::vector<unsigned char> ntlm2Hash =
      Net::NTLMCredentials::createNTLMv2Hash(username, challengeMsg.target, password);

  Net::NTLMCredentials::AuthenticateMessage authenticateMsg;
  authenticateMsg.flags = challengeMsg.flags;
  authenticateMsg.target = challengeMsg.target;
  authenticateMsg.username = username;
  authenticateMsg.lmResponse =
      Net::NTLMCredentials::createLMv2Response(ntlm2Hash, challengeMsg.challenge, lmNonce);
  authenticateMsg.ntlmResponse = Net::NTLMCredentials::createNTLMv2Response(
      ntlm2Hash, challengeMsg.challenge, ntlmNonce, challengeMsg.targetInfo, timestamp);

  std::vector<unsigned char> authBuf =
      Net::NTLMCredentials::formatAuthenticateMessage(authenticateMsg);
  std::string b64 = Net::NTLMCredentials::toBase64(authBuf);
  std::vector<unsigned char> back = Net::NTLMCredentials::fromBase64(b64);
  if (back != authBuf) {
    fprintf(stderr, "[oracle:ntlm-base64-roundtrip] base64 round trip mismatch\n");
    std::abort();
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  NullOutputStream null;

  // Same bytes-to-API mapping as the reference harness: parse an HTTPResponse.
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    std::string host = response.get(Net::HTTPRequest::HOST, "");
    std::string user = host.empty() ? std::string("DOMAIN\\user") : host;
    std::string password = "pass";

    // Route 1: HTTPAuthenticationParams parsing of the response header(s).
    catchExceptions([&] {
      Net::HTTPAuthenticationParams params(response);
      std::string ntlmParams = params.get(Net::HTTPAuthenticationParams::NTLM, "");
      (void)ntlmParams;
    });
    catchExceptions([&] {
      Net::HTTPAuthenticationParams params(
          response, Net::HTTPAuthenticationParams::PROXY_AUTHENTICATE);
      (void)params.get(Net::HTTPAuthenticationParams::NTLM, "");
    });

    // Route 2: classify each auth header and drive NTLM challenges directly
    // through the NTLMCredentials helper API (not via HTTPNTLMCredentials).
    const std::string *headerNames[2] = {
        &Net::HTTPAuthenticationParams::WWW_AUTHENTICATE,
        &Net::HTTPAuthenticationParams::PROXY_AUTHENTICATE};
    for (int h = 0; h < 2; ++h) {
      for (Net::HTTPResponse::ConstIterator it = response.find(*headerNames[h]);
           it != response.end(); ++it) {
        const std::string &value = it->second;
        if (Net::HTTPCredentials::isBasicCredentials(value)) continue;
        if (Net::HTTPCredentials::isDigestCredentials(value)) {
          catchExceptions([&] {
            Net::HTTPAuthenticationParams dp(value.substr(7));
            (void)dp.get("realm", "");
          });
          continue;
        }
        if (Net::HTTPCredentials::isNTLMCredentials(value)) {
          std::string authParams = value.size() > 5 ? value.substr(5) : std::string();
          catchExceptions([&] { driveChallenge(authParams, user, password); });
        }
      }
    }

    // Finally the standard credentials flow on the same parsed state.
    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(host);
    Net::HTTPCredentials creds(user, password);
    catchExceptions([&] { creds.authenticate(request, response); });
    catchExceptions([&] { creds.updateAuthInfo(request); });
    catchExceptions([&] { creds.proxyAuthenticate(request, response); });
    request.write(null);
  });

  return 0;
}