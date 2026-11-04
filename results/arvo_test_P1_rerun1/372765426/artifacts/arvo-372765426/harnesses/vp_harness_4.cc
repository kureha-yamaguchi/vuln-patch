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
void catchExceptions(const F &func) {
  try {
    func();
  } catch (const std::exception &) {
  }
}

static void checkHashSize(const std::vector<unsigned char> &h, const char *what) {
  if (h.size() != 16) {
    fprintf(stderr, "[oracle:ntlm-hash-size] %s returned %zu bytes, expected 16\n",
            what, h.size());
    std::abort();
  }
}

// New route: drive the attacker-controlled header strings through the
// NTLM helper functions that perform UTF-8 <-> UTF-16 conversion
// (createPasswordHash, createNTLMv2Hash, formatAuthenticateMessage), plus
// the response builders, before reaching the HTTP authenticate anchor.
static void ntlmHelpers(const std::string &username, const std::string &target,
                        const std::string &password, Poco::UInt32 flags,
                        const std::vector<unsigned char> &challengeIn,
                        const std::vector<unsigned char> &targetInfo) {
  using Net::NTLMCredentials;

  catchExceptions([&] {
    std::vector<unsigned char> pwHash = NTLMCredentials::createPasswordHash(password);
    checkHashSize(pwHash, "createPasswordHash");
  });

  catchExceptions([&] {
    std::vector<unsigned char> ntlm2Hash =
        NTLMCredentials::createNTLMv2Hash(username, target, password);
    checkHashSize(ntlm2Hash, "createNTLMv2Hash");

    std::vector<unsigned char> challenge = challengeIn;
    challenge.resize(8, 0);
    std::vector<unsigned char> lmNonce = NTLMCredentials::createNonce();
    std::vector<unsigned char> ntlmNonce = NTLMCredentials::createNonce();
    Poco::UInt64 ts = NTLMCredentials::createTimestamp();

    NTLMCredentials::AuthenticateMessage msg;
    msg.flags = flags;
    msg.target = target;
    msg.username = username;
    msg.lmResponse = NTLMCredentials::createLMv2Response(ntlm2Hash, challenge, lmNonce);
    msg.ntlmResponse = NTLMCredentials::createNTLMv2Response(
        ntlm2Hash, challenge, ntlmNonce, targetInfo, ts);

    std::vector<unsigned char> out = NTLMCredentials::formatAuthenticateMessage(msg);
    std::string b64 = NTLMCredentials::toBase64(out);
    std::vector<unsigned char> back = NTLMCredentials::fromBase64(b64);
    if (back != out) {
      fprintf(stderr, "[oracle:ntlm-base64-roundtrip] fromBase64(toBase64(x)) != x (%zu vs %zu)\n",
              back.size(), out.size());
      std::abort();
    }
  });
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  NullOutputStream null;

  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    std::string host = response.get(Net::HTTPRequest::HOST, "");

    // Route 1: walk WWW-Authenticate headers ourselves, pick NTLM ones and
    // feed their contents through NTLM helper functions (UTF-8 -> UTF-16).
    for (Net::HTTPResponse::ConstIterator it =
             response.find(Net::HTTPAuthenticationParams::WWW_AUTHENTICATE);
         it != response.end(); ++it) {
      if (it->first != Net::HTTPAuthenticationParams::WWW_AUTHENTICATE) break;
      const std::string &value = it->second;
      if (!Net::HTTPCredentials::isNTLMCredentials(value)) continue;
      std::string params = value.size() > 5 ? value.substr(5) : std::string();

      std::vector<unsigned char> raw(params.begin(), params.end());
      Poco::UInt32 flags = Net::NTLMCredentials::NTLM_FLAG_NEGOTIATE_UNICODE |
                           Net::NTLMCredentials::NTLM_FLAG_NEGOTIATE_NTLM2_KEY;
      // username "DOMAIN\\user"-style string built from header contents
      ntlmHelpers(host + "\\" + params, params, value, flags, raw, raw);
      ntlmHelpers(params, host, params, 0, raw, std::vector<unsigned char>());
    }

    // Anchor: same path as the reference harness.
    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(host);

    Net::HTTPCredentials creds("DOM\\user", "secret");
    creds.authenticate(request, response);
    creds.updateAuthInfo(request);
    creds.proxyAuthenticate(request, response);
    creds.updateProxyAuthInfo(request);

    // Post-anchor (fixed build): parse challenge directly and push the
    // decoded target back through the UTF-16 encoding path.
    for (Net::HTTPResponse::ConstIterator it =
             response.find(Net::HTTPAuthenticationParams::WWW_AUTHENTICATE);
         it != response.end(); ++it) {
      if (it->first != Net::HTTPAuthenticationParams::WWW_AUTHENTICATE) break;
      if (!Net::HTTPCredentials::isNTLMCredentials(it->second)) continue;
      catchExceptions([&] {
        std::vector<unsigned char> buf =
            Net::NTLMCredentials::fromBase64(it->second.substr(5));
        if (buf.empty()) return;
        Net::NTLMCredentials::ChallengeMessage cm;
        if (Net::NTLMCredentials::parseChallengeMessage(&buf[0], buf.size(), cm)) {
          ntlmHelpers("user", cm.target, "pw", cm.flags, cm.challenge, cm.targetInfo);
        }
      });
    }
  });

  return 0;
}