#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "Poco/MemoryStream.h"
#include "Poco/Net/EscapeHTMLStream.h"
#include "Poco/Net/HTMLForm.h"
#include "Poco/Net/HTTPCredentials.h"
#include "Poco/Net/HTTPRequest.h"
#include "Poco/Net/HTTPResponse.h"
#include "Poco/Net/HTTPNTLMCredentials.h"
#include "Poco/Net/NTLMCredentials.h"
#include "Poco/Net/OAuth10Credentials.h"
#include "Poco/Net/OAuth20Credentials.h"
#include "Poco/NullStream.h"

using namespace Poco;

template <class F>
static void catchExceptions(const F &func) {
  try {
    func();
  } catch (const std::exception &) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // The whole input is treated as a base64-encoded NTLM challenge string.
  // This is the same bytes-to-API mapping the reference PoC relies on when it
  // feeds "NTLM TlRMTVNTUAAC..." through the credential path — except here we
  // drive the challenge directly into HTTPNTLMCredentials::authenticate's
  // two-string overload, a public entry point no accepted harness exercises.
  std::string payload(reinterpret_cast<const char *>(data), size);

  // ROUTE 1 (new): drive the raw base64 challenge straight into the NTLM
  // credentials object via the (request, authParams) overload. This reaches
  // createNTLMMessage -> fromBase64 -> parseChallengeMessage -> TextConverter
  // -> queryConvert without going through WWW-Authenticate header parsing.
  catchExceptions([&] {
    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost("example.com");

    Net::HTTPNTLMCredentials ntlm("user\\domain", "password");
    // The second argument is exactly what HTTPCredentials::authenticate would
    // have passed after stripping the "NTLM " prefix: the base64 blob.
    ntlm.authenticate(request, payload);
  });

  // ROUTE 1b: also exercise the host-empty branch so createNTLMContext/host
  // handling runs on a different internal state before the parse.
  catchExceptions([&] {
    Net::HTTPRequest request(Net::HTTPRequest::HTTP_POST, "/x");
    request.setHost("h");

    Net::HTTPNTLMCredentials ntlm;
    ntlm.setUsername("a@b");
    ntlm.setPassword("pw");
    ntlm.authenticate(request, payload);
  });

  // ROUTE 2: decode the base64 ourselves via the public NTLMCredentials
  // helper and feed the raw decoded buffer directly to parseChallengeMessage.
  // This is the most direct possible entry into the crash frame: it removes
  // every layer above parseChallengeMessage, so a sibling malformed buffer
  // (bad targetDesc.offset/length vs size that still passes the overflow
  // check but makes buffer+offset walk out of bounds in TextConverter) reaches
  // queryConvert the fastest. It also calls fromBase64 directly.
  catchExceptions([&] {
    std::vector<unsigned char> buffer = Net::NTLMCredentials::fromBase64(payload);
    if (!buffer.empty()) {
      Net::NTLMCredentials::ChallengeMessage challengeMsg;
      bool ok = Net::NTLMCredentials::parseChallengeMessage(
          &buffer[0], buffer.size(), challengeMsg);

      // ORACLE: if parseChallengeMessage reports success, then the target
      // field it produced must round-trip as a valid UTF-8 string of a sane
      // length. parseChallengeMessage with NTLM_FLAG_NEGOTIATE_UNICODE does a
      // UTF16->UTF8 convert whose source is buffer+targetDesc.offset for
      // targetDesc.length bytes; any correct implementation must have kept that
      // slice strictly inside [0, size). We cannot re-read the descriptor, but
      // we can assert a basic sanity relation: the converted target must not be
      // longer than the input could possibly justify (each UTF-8 char needs at
      // least 2 source bytes in UTF-16, and the source cannot exceed the whole
      // buffer).
      if (ok) {
        if (challengeMsg.target.size() > buffer.size() * 4 + 16) {
          fprintf(stderr,
                  "[oracle:target-overrun] converted target (%zu bytes) exceeds "
                  "plausible bound for %zu-byte challenge\n",
                  challengeMsg.target.size(), buffer.size());
          std::abort();
        }
      }
    }
  });

  // ROUTE 3: fold the decoded challenge back through the raw buffer overload
  // with a deliberately shortened size, so parseChallengeMessage sees a
  // size smaller than the descriptor claims. Any correct implementation must
  // reject (return false) rather than read past the shrunken buffer — a sibling
  // of the original out-of-bounds read the fix was meant to address.
  catchExceptions([&] {
    std::vector<unsigned char> buffer = Net::NTLMCredentials::fromBase64(payload);
    if (buffer.size() >= 2) {
      std::size_t shortSize = buffer.size() / 2;
      Net::NTLMCredentials::ChallengeMessage challengeMsg;
      Net::NTLMCredentials::parseChallengeMessage(&buffer[0], shortSize,
                                                  challengeMsg);
    }
  });

  return 0;
}