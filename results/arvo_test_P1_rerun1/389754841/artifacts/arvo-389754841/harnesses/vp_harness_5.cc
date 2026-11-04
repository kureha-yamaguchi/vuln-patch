#include "Poco/MemoryStream.h"
#include "Poco/Net/EscapeHTMLStream.h"
#include "Poco/Net/HTMLForm.h"
#include "Poco/Net/HTTPCredentials.h"
#include "Poco/Net/HTTPRequest.h"
#include "Poco/Net/HTTPResponse.h"
#include "Poco/Net/OAuth10Credentials.h"
#include "Poco/Net/OAuth20Credentials.h"
#include "Poco/NullStream.h"

#include "Poco/Net/HTTPNTLMCredentials.h"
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
  // Treat the whole fuzzed buffer as an HTTP response (same bytes->API mapping
  // as the reference seed: it is parsed as an HTTPResponse carrying a
  // WWW-Authenticate: NTLM <base64> header).
  //
  // NEW ROUTE: instead of only going through HTTPCredentials::authenticate,
  // we pull the NTLM auth params out of the parsed response and feed them
  // directly into HTTPNTLMCredentials::authenticate(request, authParams) and
  // into the lower-level NTLMCredentials::fromBase64 / parseChallengeMessage,
  // so the same malformed challenge drives sibling entry points.

  std::string authParams;

  // Parse the response and extract the NTLM parameter string, mirroring what
  // HTTPCredentials::authenticate does internally (iter->second.substr(5)).
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    for (Net::HTTPResponse::ConstIterator iter =
             response.find(Net::HTTPAuthenticationParams::WWW_AUTHENTICATE);
         iter != response.end(); ++iter) {
      const std::string &value = iter->second;
      if (Net::HTTPCredentials::isNTLMCredentials(value)) {
        authParams = value.substr(5);
        break;
      }
    }
  });

  // Route A: drive the extracted params straight through the NTLM credentials
  // object's own authenticate() overload (sibling entry point into
  // createNTLMMessage -> parseChallengeMessage), bypassing the generic
  // HTTPCredentials dispatcher that the reference harness used.
  catchExceptions([&] {
    Net::HTTPNTLMCredentials ntlm;
    ntlm.setUsername("user");
    ntlm.setPassword("pass");
    ntlm.setHost("example.com");

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost("example.com");

    // authenticate(HTTPRequest&, const std::string& authParams)
    ntlm.authenticate(request, authParams);
  });

  // Route B: exercise createNTLMMessage directly with the base64 challenge.
  catchExceptions([&] {
    Net::HTTPNTLMCredentials ntlm;
    ntlm.setUsername("user");
    ntlm.setPassword("pass");
    ntlm.setHost("example.com");
    std::string msg = ntlm.createNTLMMessage(authParams);
  });

  // Route C: go even lower — decode the base64 ourselves and hand the raw
  // buffer to parseChallengeMessage, the exact crash frame, through its own
  // public static entry. Add a metamorphic oracle on the BufferDesc overflow
  // that is the ROOT CAUSE: offset + length is validated with a 32-bit add
  // that can wrap, letting out-of-range descriptors pass the bounds check.
  catchExceptions([&] {
    if (authParams.empty()) return;

    std::vector<unsigned char> buffer =
        Net::NTLMCredentials::fromBase64(authParams);
    if (buffer.empty()) return;

    // Oracle: replicate the bounds-check predicate the code uses and compare
    // it against a 64-bit (non-wrapping) computation for every candidate
    // BufferDesc position in the decoded buffer. The NTLM challenge layout
    // places a BufferDesc (len:2, maxLen:2, offset:4) at offset 12 (target)
    // and, when NEGOTIATE_TARGET is set, another after the 8-byte challenge
    // plus reserved. We just scan plausible descriptor sites and check that
    // the 32-bit check used by parseChallengeMessage never disagrees with a
    // widened check for the same values. A disagreement means an input exists
    // for which the guard wraps -> out-of-bounds assign in parseChallengeMessage.
    const std::size_t bsz = buffer.size();
    for (std::size_t pos = 0; pos + 8 <= bsz; ++pos) {
      // length is UInt16 (little endian), offset is UInt32 (little endian)
      uint32_t length = (uint32_t)buffer[pos] | ((uint32_t)buffer[pos + 1] << 8);
      uint32_t offset = (uint32_t)buffer[pos + 4] |
                        ((uint32_t)buffer[pos + 5] << 8) |
                        ((uint32_t)buffer[pos + 6] << 16) |
                        ((uint32_t)buffer[pos + 7] << 24);

      // The vulnerable guard: (offset + length > size) with 32-bit arithmetic.
      uint32_t sum32 = offset + length;               // may wrap
      bool rejected_by_code = (sum32 > bsz);
      // Correct (widened) guard.
      uint64_t sum64 = (uint64_t)offset + (uint64_t)length;
      bool rejected_correct = (sum64 > (uint64_t)bsz);

      if (rejected_correct && !rejected_by_code && length > 0) {
        // The 32-bit guard accepts a descriptor the correct guard rejects:
        // parseChallengeMessage would then assign out of bounds.
        fprintf(stderr,
                "[oracle:ntlm-bufferdesc-overflow] offset=%u length=%u "
                "size=%zu sum32=%u wraps past guard\n",
                offset, length, bsz, sum32);
        std::abort();
      }
    }

    // Now actually invoke the real crash frame on the decoded buffer.
    Net::NTLMCredentials::ChallengeMessage challengeMsg;
    Net::NTLMCredentials::parseChallengeMessage(&buffer[0], buffer.size(),
                                                challengeMsg);
  });

  return 0;
}