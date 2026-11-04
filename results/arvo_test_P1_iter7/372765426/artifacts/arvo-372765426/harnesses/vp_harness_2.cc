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
#include "Poco/Base64Encoder.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sstream>

using namespace Poco;

template <class F>
static void catchExceptions(const F &func) {
  try {
    func();
  } catch (const std::exception &) {
  }
}

// Build a base64 string from raw bytes, the same encoding fromBase64 expects.
static std::string toBase64Raw(const uint8_t *data, size_t size) {
  std::ostringstream os;
  Base64Encoder enc(os);
  enc.write(reinterpret_cast<const char *>(data), static_cast<std::streamsize>(size));
  enc.close();
  return os.str();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) return 0;

  // ROUTE A (new entry point): drive HTTPNTLMCredentials::authenticate(request, authParams)
  // directly. The fuzz bytes ARE the raw NTLM challenge buffer; we base64-encode them
  // ourselves so parseChallengeMessage sees exactly the attacker-controlled
  // signature/type/BufferDesc(offset,length)/flags fields carved from (data,size).
  // This reaches createNTLMMessage -> parseChallengeMessage -> TextConverter::convert
  // -> UTF16Encoding::queryConvert through a public entry point the accepted set
  // does not use (the string-overload authenticate, not response-overload).
  catchExceptions([&] {
    std::string b64 = toBase64Raw(data, size);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost("example.com");

    Net::HTTPNTLMCredentials ntlm("user", "pass");
    // Pass the raw base64 as the NTLM auth params; createNTLMMessage will
    // fromBase64() it and run parseChallengeMessage on the resulting buffer,
    // whose offset/length descriptors come straight from the fuzzer.
    ntlm.authenticate(request, b64);
  });

  // ROUTE A' : also feed a deliberately short / degenerate base64 so fromBase64
  // can produce a tiny buffer whose descriptors still drive OOB reads
  // (H3: createNTLMMessage dereferences buffer[0] without rechecking min size).
  catchExceptions([&] {
    // Prefix with the NTLMSSP signature + CHALLENGE type so we pass the early
    // validation and reach the BufferDesc arithmetic, then splice fuzz bytes
    // into the descriptor region.
    unsigned char hdr[48];
    std::memset(hdr, 0, sizeof(hdr));
    // "NTLMSSP\0"
    std::memcpy(hdr, "NTLMSSP", 7);
    hdr[7] = 0;
    // message type = 2 (CHALLENGE), little endian
    hdr[8] = 0x02; hdr[9] = 0; hdr[10] = 0; hdr[11] = 0;
    // Fill the rest of the header (target BufferDesc, flags, challenge,
    // reserved, targetInfo BufferDesc) from the fuzz bytes so the fuzzer
    // controls offset/length/flags without clamping.
    size_t fill = size < (sizeof(hdr) - 12) ? size : (sizeof(hdr) - 12);
    std::memcpy(hdr + 12, data, fill);

    // Total buffer is only the header plus whatever tail bytes the fuzzer
    // provides, so offset/length pointing past this small buffer triggers OOB.
    std::string raw(reinterpret_cast<const char *>(hdr), sizeof(hdr));
    if (size > fill) {
      raw.append(reinterpret_cast<const char *>(data + fill), size - fill);
    }

    std::string b64 = toBase64Raw(reinterpret_cast<const uint8_t *>(raw.data()),
                                  raw.size());

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost("example.com");

    Net::HTTPNTLMCredentials ntlm("user", "pass");
    ntlm.authenticate(request, b64);
  });

  // ANCHOR: keep the reference PoC mapping so the recorded seed stays valid.
  // Parse (data,size) as a full HTTP response and route through the generic
  // HTTPCredentials path (the original crash route). This runs AFTER the new
  // routes above so that on the fixed build the new routes get exercised first.
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Net::HTTPRequest::HOST, "example.com"));

    Net::HTTPCredentials creds("user", "pass");
    creds.authenticate(request, response);
  });

  return 0;
}