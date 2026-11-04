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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ROUTE A (new): drive the fuzzed bytes directly into the NTLMCredentials
  // challenge parser, bypassing HTTP response/header parsing entirely.
  // This exercises fromBase64 -> parseChallengeMessage -> readBufferDesc ->
  // TextConverter::convert -> UTF16Encoding::queryConvert along a path that
  // the accepted HTTPCredentials::authenticate harnesses do not take.

  // The PoC's challenge payload is a base64 token embedded in the input.
  // We treat the whole input as a candidate base64 string first, then also
  // treat the raw bytes as an already-decoded challenge buffer.
  if (size == 0) return 0;

  const std::string input(reinterpret_cast<const char *>(data), size);

  // 1) Try the base64 route: fromBase64 is a public sibling entry that the
  //    real createNTLMMessage uses before parseChallengeMessage.
  catchExceptions([&] {
    std::vector<unsigned char> buffer = Net::NTLMCredentials::fromBase64(input);
    if (!buffer.empty()) {
      Net::NTLMCredentials::ChallengeMessage challengeMsg;
      // Direct call into the crash-region parser with a caller-controlled,
      // untrusted buffer/size — the same buffer+offset arithmetic that the
      // reported SEGV stems from.
      Net::NTLMCredentials::parseChallengeMessage(&buffer[0], buffer.size(),
                                                   challengeMsg);
    }
  });

  // 2) Also feed the RAW fuzz bytes straight to parseChallengeMessage. This
  //    lets the fuzzer control the NTLM header, type, flags and the target
  //    BufferDesc (offset/length) byte-for-byte, so mutations can drive the
  //    out-of-bounds UTF16 walk through a non-base64-filtered route.
  catchExceptions([&] {
    Net::NTLMCredentials::ChallengeMessage challengeMsg;
    Net::NTLMCredentials::parseChallengeMessage(data, size, challengeMsg);
  });

  // 3) Round-trip / sibling exercise: if a buffer decoded cleanly, run it
  //    back through toBase64 and re-decode, exercising the base64 codec
  //    sibling path that feeds the same parser.
  catchExceptions([&] {
    std::vector<unsigned char> buffer = Net::NTLMCredentials::fromBase64(input);
    if (!buffer.empty()) {
      std::string reenc = Net::NTLMCredentials::toBase64(buffer);
      std::vector<unsigned char> buffer2 =
          Net::NTLMCredentials::fromBase64(reenc);
      // Metamorphic: re-encoding then decoding a decoded buffer must yield
      // the identical bytes for any correct base64 implementation.
      if (buffer2.size() == buffer.size() &&
          !buffer2.empty() &&
          std::memcmp(&buffer[0], &buffer2[0], buffer.size()) != 0) {
        fprintf(stderr,
                "[oracle:ntlm-base64-roundtrip] decode(encode(decode(x))) "
                "!= decode(x)\n");
        std::abort();
      }
      Net::NTLMCredentials::ChallengeMessage challengeMsg;
      Net::NTLMCredentials::parseChallengeMessage(&buffer2[0], buffer2.size(),
                                                   challengeMsg);
    }
  });

  // 4) ANCHOR: keep the reference harness's bytes->API mapping so the recorded
  //    PoC remains a valid seed. Parse the input as an HTTP response and drive
  //    the full HTTPCredentials::authenticate NTLM path — the original crash
  //    route — AFTER the new direct-parser routes above have run.
  {
    NullOutputStream null;
    catchExceptions([&] {
      MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
      Net::HTTPResponse response;
      response.read(stream);

      Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
      request.setHost(response.get(Net::HTTPRequest::HOST, ""));

      Net::HTTPCredentials creds;
      creds.authenticate(request, response);
    });
  }

  return 0;
}