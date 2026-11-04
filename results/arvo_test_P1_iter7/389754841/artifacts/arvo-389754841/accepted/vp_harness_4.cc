#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "Poco/MemoryStream.h"
#include "Poco/Net/HTTPCredentials.h"
#include "Poco/Net/HTTPRequest.h"
#include "Poco/Net/HTTPResponse.h"
#include "Poco/Net/HTTPNTLMCredentials.h"
#include "Poco/NullStream.h"

using namespace Poco;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  NullOutputStream null;

  // We carve the fuzz bytes as the base64 NTLM challenge token. The recorded
  // PoC is an HTTP response whose WWW-Authenticate: NTLM <base64> value drives
  // the challenge parse; we mirror that bytes->API mapping but splice the
  // fuzzer-controlled token into the NTLM header ourselves so execution starts
  // already inside the NTLM dialect, then drive the HTTPNTLMCredentials entry
  // point directly (a route the generic reference harness never takes).

  // Route A: build a synthetic HTTP response containing a WWW-Authenticate:
  // NTLM line whose token is the raw fuzz payload, and call the
  // HTTPNTLMCredentials::authenticate(request, response) overload DIRECTLY
  // (frame #4 in the crash stack), bypassing HTTPCredentials dispatch.
  try {
    std::string token(reinterpret_cast<const char *>(data), size);

    Net::HTTPResponse response;
    // Emit the fixed header shape that selects the NTLM branch; the fuzzer
    // owns the token after "NTLM ".
    response.set(Net::HTTPAuthenticationParams::WWW_AUTHENTICATE,
                 std::string("NTLM ") + token);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost("example.com");

    Net::HTTPNTLMCredentials ntlm("user", "pass");
    ntlm.authenticate(request, response);
    request.write(null);
  } catch (const std::exception &) {
  } catch (...) {
  }

  // Route B: feed the fuzz bytes straight into the two-arg string overload
  // HTTPNTLMCredentials::authenticate(request, token). This reaches
  // createNTLMMessage -> fromBase64 -> parseChallengeMessage with the raw
  // attacker-controlled token, the most direct path into the overflow-prone
  // offset/length bound check, without any HTTP header reconstruction.
  try {
    std::string token(reinterpret_cast<const char *>(data), size);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost("example.com");

    Net::HTTPNTLMCredentials ntlm("user", "pass");
    ntlm.authenticate(request, token);
    request.write(null);
  } catch (const std::exception &) {
  } catch (...) {
  }

  // Route C: also exercise the parse via the raw-parsed HTTP response read
  // from the fuzz bytes themselves (as the PoC does), but through the
  // dedicated HTTPNTLMCredentials object rather than the HTTPCredentials
  // dispatcher, so the challenge value comes from an actually-parsed response.
  try {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    try {
      request.setHost(response.get(Net::HTTPRequest::HOST));
    } catch (...) {
      request.setHost("example.com");
    }

    Net::HTTPNTLMCredentials ntlm("user", "pass");
    ntlm.authenticate(request, response);
    request.write(null);
  } catch (const std::exception &) {
  } catch (...) {
  }

  return 0;
}