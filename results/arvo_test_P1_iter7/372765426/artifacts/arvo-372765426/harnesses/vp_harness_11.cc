#include "Poco/MemoryStream.h"
#include "Poco/Net/EscapeHTMLStream.h"
#include "Poco/Net/HTMLForm.h"
#include "Poco/Net/HTTPCredentials.h"
#include "Poco/Net/HTTPRequest.h"
#include "Poco/Net/HTTPResponse.h"
#include "Poco/Net/OAuth10Credentials.h"
#include "Poco/Net/OAuth20Credentials.h"
#include "Poco/NullStream.h"

#include "Poco/Net/DNS.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

using namespace Poco;

template <class F>
static void catchExceptions(const F &func) {
  try {
    func();
  } catch (const std::exception &) {
  } catch (...) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ------------------------------------------------------------------
  // NEW ROUTE (H8): drive the fuzzer bytes straight through the public
  // DNS IDN-label decode entry point. decodeIDNLabel() runs an ACE/
  // punycode->Unicode decode and then hands attacker-controlled label
  // text through TextConverter::convert, the same converter machinery
  // that feeds Poco::UTF16Encoding::queryConvert in the NTLM crash.
  // The controlling field here is the *label length* implied by the
  // encoded bytes vs. the real decoded buffer, so we give libFuzzer
  // the whole byte range with no clamping.
  //
  // We take the raw (data, size) as the encoded IDN label directly so
  // the recorded PoC and its mutations flow in unmodified (no length
  // prefix, no re-encoding).
  // ------------------------------------------------------------------
  {
    std::string encoded(reinterpret_cast<const char *>(data), size);

    catchExceptions([&] {
      // Primary site: decode an attacker-controlled IDN/ACE label.
      std::string decoded = Net::DNS::decodeIDNLabel(encoded);

      // Re-feed the decoded output through the decoder again
      // (re-entrant / idempotence-style probe) to exercise the
      // converter length-trust path a second time with a different
      // buffer shape.
      catchExceptions([&] {
        std::string again = Net::DNS::decodeIDNLabel(decoded);
        (void)again;
      });
    });

    // Also drive a label carved from a sub-range so a short/degenerate
    // ACE prefix with an inconsistent implied length reaches the
    // converter (sibling of the "tiny buffer, big reported length"
    // assumption).
    if (size > 4) {
      std::string sub(reinterpret_cast<const char *>(data) + 4, size - 4);
      catchExceptions([&] {
        std::string decoded = Net::DNS::decodeIDNLabel(sub);
        (void)decoded;
      });
    }

    // ACE-prefixed form: "xn--" is the IDN marker that selects the
    // punycode decode branch; splice the fuzz bytes behind the fixed
    // marker so the decoder starts inside the right dialect instead of
    // having to rediscover it.
    catchExceptions([&] {
      std::string ace = "xn--";
      ace.append(reinterpret_cast<const char *>(data), size);
      std::string decoded = Net::DNS::decodeIDNLabel(ace);
      (void)decoded;
    });
  }

  // ------------------------------------------------------------------
  // Keep the original NTLM anchor reachable too, so that on the FIXED
  // build (where the DNS route explores freely) the known-crash path
  // is still available to the mutator from the seed. This runs AFTER
  // the new route so the new route is real work, not a decoration.
  // ------------------------------------------------------------------
  catchExceptions([&] {
    NullOutputStream null;
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    catchExceptions([&] {
      request.setHost(response.get(Net::HTTPRequest::HOST));
    });

    Net::HTTPCredentials creds;
    creds.authenticate(request, response);
  });

  return 0;
}