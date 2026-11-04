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
  if (size == 0) return 0;

  // ---------------------------------------------------------------------
  // ROUTE 1 (NEW, DIRECT): feed the fuzzed bytes straight into the public
  // static NTLMCredentials::parseChallengeMessage. The reference harness
  // only reaches this via HTTP header parsing + base64 decoding; here we
  // supply the raw (mutated) challenge buffer directly, so the attacker-
  // controlled BufferDesc offset/length fields are exercised against the
  // "offset + length > size" bounds check with arbitrary bytes. That check
  // can overflow (both UInt32), letting convert()/queryConvert() walk past
  // the buffer -- the same root cause, reached by a different entry path.
  // ---------------------------------------------------------------------
  catchExceptions([&] {
    std::vector<unsigned char> buf(data, data + size);
    Net::NTLMCredentials::ChallengeMessage challengeMsg;
    bool ok = Net::NTLMCredentials::parseChallengeMessage(
        &buf[0], buf.size(), challengeMsg);

    // If parsing claimed success, the target/targetInfo it extracted must
    // sit entirely inside the supplied buffer. A correct implementation can
    // never hand back a target longer than the input it was given.
    if (ok) {
      if (challengeMsg.target.size() > buf.size() * 4 + 16) {
        fprintf(stderr,
                "[oracle:ntlm-target-overrun] target size %zu exceeds "
                "plausible bound for buffer of %zu bytes\n",
                challengeMsg.target.size(), buf.size());
        std::abort();
      }
    }
  });

  // ---------------------------------------------------------------------
  // ROUTE 2 (NEW): drive the fuzzed bytes through base64 decode -> parse,
  // mirroring createNTLMMessage's path but calling fromBase64 directly
  // (an uncovered route-in function). Also round-trip through toBase64 as
  // a metamorphic check.
  // ---------------------------------------------------------------------
  catchExceptions([&] {
    std::string b64(reinterpret_cast<const char *>(data), size);
    std::vector<unsigned char> decoded = Net::NTLMCredentials::fromBase64(b64);
    if (!decoded.empty()) {
      // Metamorphic: re-encoding the decoded bytes then decoding again must
      // yield the same byte vector (base64 is a faithful round-trip).
      std::string reenc = Net::NTLMCredentials::toBase64(decoded);
      std::vector<unsigned char> decoded2 =
          Net::NTLMCredentials::fromBase64(reenc);
      if (decoded2 != decoded) {
        fprintf(stderr,
                "[oracle:base64-roundtrip] decode(encode(decode(x))) != "
                "decode(x)\n");
        std::abort();
      }

      Net::NTLMCredentials::ChallengeMessage challengeMsg;
      Net::NTLMCredentials::parseChallengeMessage(&decoded[0], decoded.size(),
                                                  challengeMsg);
    }
  });

  // ---------------------------------------------------------------------
  // ROUTE 3 (NEW): exercise sibling formatting/splitting entry points with
  // fuzzed strings. splitUsername and formatNegotiateMessage are uncovered
  // route-in functions; formatNegotiateMessage internally runs the same
  // TextConverter machinery.
  // ---------------------------------------------------------------------
  catchExceptions([&] {
    std::string userAndDomain(reinterpret_cast<const char *>(data), size);
    std::string username;
    std::string domain;
    Net::NTLMCredentials::splitUsername(userAndDomain, username, domain);

    Net::NTLMCredentials::NegotiateMessage negMsg;
    negMsg.domain = domain;
    std::vector<unsigned char> neg =
        Net::NTLMCredentials::formatNegotiateMessage(negMsg);
    if (!neg.empty()) {
      (void)Net::NTLMCredentials::toBase64(neg);
    }
  });

  // ---------------------------------------------------------------------
  // ANCHOR: keep the recorded PoC's bytes-to-API mapping. The PoC is a raw
  // HTTP response whose WWW-Authenticate header carries the NTLM challenge;
  // feed (data,size) unchanged through the HTTPResponse -> HTTPCredentials
  // path that originally produced the crash, after the new routes above have
  // already done their work (so on a fixed build the whole harness runs).
  // ---------------------------------------------------------------------
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Net::HTTPRequest::HOST, "localhost"));

    Net::HTTPCredentials creds;
    creds.authenticate(request, response);
  });

  return 0;
}