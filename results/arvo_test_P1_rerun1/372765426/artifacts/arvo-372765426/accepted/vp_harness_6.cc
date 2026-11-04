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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  NullOutputStream null;

  // ----------------------------------------------------------------------
  // ANCHOR: keep the reference harness's byte-to-API mapping intact so the
  // recorded PoC still drives HTTPResponse::read -> HTTPCredentials::authenticate
  // the same way, reaching the known crash site.
  // ----------------------------------------------------------------------
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Net::HTTPRequest::HOST));

    Net::HTTPCredentials creds;
    creds.authenticate(request, response);
    creds.updateAuthInfo(request);
    creds.proxyAuthenticate(request, response);
    creds.updateProxyAuthInfo(request);
  });

  // ----------------------------------------------------------------------
  // NEW ROUTE 1: drive the SAME bytes directly into the NTLM challenge parser
  // via the public static API (fromBase64 -> parseChallengeMessage). This is a
  // different entry path into NTLMCredentials::parseChallengeMessage than the
  // HTTP header path the reference harness uses: here the whole (data,size)
  // payload is interpreted as the base64 challenge body, so the untrusted
  // BufferDesc.offset/length fields that feed TextConverter::convert are driven
  // directly by the fuzzer without any HTTP framing in the way.
  // ----------------------------------------------------------------------
  catchExceptions([&] {
    std::string b64(reinterpret_cast<const char *>(data), size);

    std::vector<unsigned char> buffer = Net::NTLMCredentials::fromBase64(b64);
    if (!buffer.empty()) {
      Net::NTLMCredentials::ChallengeMessage challengeMsg;
      // This is the exact call createNTLMMessage makes; it walks the same
      // BufferDesc arithmetic and the same UTF16 TextConverter::convert that
      // the crash frame sits in.
      bool ok = Net::NTLMCredentials::parseChallengeMessage(
          &buffer[0], buffer.size(), challengeMsg);

      if (ok) {
        // Exercise the format/round-trip side on the parsed state so that on a
        // fixed build (where parseChallengeMessage no longer segfaults) the
        // fuzzer keeps exploring downstream formatting too.
        std::string joined;
        joined.append(challengeMsg.target);
        (void)joined;
      }
    }
  });

  // ----------------------------------------------------------------------
  // NEW ROUTE 2: feed a fuzzer-derived prefix of the payload as a base64 blob,
  // and a username split off the tail, into splitUsername + fromBase64 +
  // parseChallengeMessage. Carving our own split exposes parseChallengeMessage
  // to a buffer whose size is independent of HTTP framing, which can realize
  // BufferDesc.offset/length combinations the header path never produces.
  // ----------------------------------------------------------------------
  catchExceptions([&] {
    if (size < 2) return;

    // first byte: how many tail bytes to treat as "username\\domain"
    size_t userLen = static_cast<size_t>(data[0]) % (size);
    if (userLen > size - 1) userLen = size - 1;
    size_t bodyLen = size - 1 - userLen;

    std::string userAndDomain(
        reinterpret_cast<const char *>(data + 1 + bodyLen), userLen);
    std::string username;
    std::string domain;
    Net::NTLMCredentials::splitUsername(userAndDomain, username, domain);
    (void)username;
    (void)domain;

    std::string b64(reinterpret_cast<const char *>(data + 1), bodyLen);
    std::vector<unsigned char> buffer = Net::NTLMCredentials::fromBase64(b64);
    if (!buffer.empty()) {
      Net::NTLMCredentials::ChallengeMessage challengeMsg;
      Net::NTLMCredentials::parseChallengeMessage(
          &buffer[0], buffer.size(), challengeMsg);
    }
  });

  // ----------------------------------------------------------------------
  // NEW ROUTE 3: pass the raw (unfiltered) payload bytes themselves as the
  // challenge buffer (bypassing base64 entirely). This reaches
  // parseChallengeMessage's BufferDesc arithmetic with arbitrary, fuzzer-
  // controlled byte layouts -- the most direct way to vary targetDesc.offset,
  // targetDesc.length and the NEGOTIATE_UNICODE flag that selects the UTF16
  // TextConverter path that crashes in queryConvert.
  // ----------------------------------------------------------------------
  catchExceptions([&] {
    if (size == 0) return;
    Net::NTLMCredentials::ChallengeMessage challengeMsg;
    Net::NTLMCredentials::parseChallengeMessage(
        reinterpret_cast<const unsigned char *>(data), size, challengeMsg);

    // Re-encode whatever (possibly truncated) target we recovered to keep
    // toBase64 on the explored path for the fixed build.
    std::vector<unsigned char> raw(challengeMsg.target.begin(),
                                   challengeMsg.target.end());
    std::string round = Net::NTLMCredentials::toBase64(raw);
    (void)round;
  });

  return 0;
}