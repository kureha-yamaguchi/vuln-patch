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

using namespace Poco;

template <class F>
static void catchExceptions(const F &func) {
  try {
    func();
  } catch (const std::exception &) {
  }
}

// NTLM flags
static const Poco::UInt32 NTLM_FLAG_NEGOTIATE_UNICODE = 0x00000001;
static const Poco::UInt32 NTLM_FLAG_NEGOTIATE_TARGET  = 0x00000004;
static const Poco::UInt32 NTLM_FLAG_NEGOTIATE_NTLM2_KEY = 0x00080000;

static void put16(std::vector<unsigned char>& b, Poco::UInt16 v) {
  b.push_back((unsigned char)(v & 0xff));
  b.push_back((unsigned char)((v >> 8) & 0xff));
}
static void put32(std::vector<unsigned char>& b, Poco::UInt32 v) {
  b.push_back((unsigned char)(v & 0xff));
  b.push_back((unsigned char)((v >> 8) & 0xff));
  b.push_back((unsigned char)((v >> 16) & 0xff));
  b.push_back((unsigned char)((v >> 24) & 0xff));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  NullOutputStream null;

  // ------------------------------------------------------------------
  // ANCHOR: exact reference byte-to-API mapping for the recorded PoC.
  // Parse (data,size) as an HTTP response and run credential authenticate.
  // This reaches parseChallengeMessage via the targetDesc (PoC) branch.
  // ------------------------------------------------------------------
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Net::HTTPRequest::HOST, ""));

    Net::HTTPCredentials creds;
    creds.authenticate(request, response);
    creds.updateAuthInfo(request);
    creds.proxyAuthenticate(request, response);
    creds.updateProxyAuthInfo(request);
  });

  // ------------------------------------------------------------------
  // NEW ROUTE (H1): build the NTLM challenge container in the harness
  // with NEGOTIATE_TARGET set so the targetInfo descriptor branch of
  // parseChallengeMessage is exercised. The fuzzer owns the targetInfo
  // (and targetDesc) offset/length fields and the flags, so it can
  // violate the unchecked `offset + length > size` assumption via the
  // targetInfo path that the PoC never touches.
  //
  // We feed this through the SAME public entry point as the PoC
  // (HTTPResponse + HTTPCredentials::authenticate), so on the fixed
  // build the whole thing runs and the fuzzer explores from here.
  // ------------------------------------------------------------------
  if (size >= 16) {
    // Carve controlling fields straight from fuzz bytes (no clamping).
    Poco::UInt16 targetLen    = (Poco::UInt16)(data[0] | (data[1] << 8));
    Poco::UInt32 targetOff    = (Poco::UInt32)(data[2] | (data[3] << 8) |
                                               (data[4] << 16) | (data[5] << 24));
    Poco::UInt16 targetInfoLen = (Poco::UInt16)(data[6] | (data[7] << 8));
    Poco::UInt32 targetInfoOff = (Poco::UInt32)(data[8] | (data[9] << 8) |
                                                (data[10] << 16) | (data[11] << 24));
    // flags: always OR in the bits we need to drive the target/targetInfo
    // unicode decode branch, but let the fuzzer vary the rest.
    Poco::UInt32 fuzzFlags = (Poco::UInt32)(data[12] | (data[13] << 8) |
                                            (data[14] << 16) | (data[15] << 24));
    Poco::UInt32 flags = fuzzFlags |
                         NTLM_FLAG_NEGOTIATE_UNICODE |
                         NTLM_FLAG_NEGOTIATE_TARGET;

    // Optional trailing payload becomes the message body tail.
    const uint8_t *payload = (size > 16) ? data + 16 : nullptr;
    size_t payloadLen = (size > 16) ? size - 16 : 0;

    // Build the NTLM type-2 (challenge) message.
    std::vector<unsigned char> msg;
    // signature "NTLMSSP\0"
    const char sig[8] = { 'N','T','L','M','S','S','P','\0' };
    for (int i = 0; i < 8; ++i) msg.push_back((unsigned char)sig[i]);
    // message type = 2 (CHALLENGE)
    put32(msg, 2);
    // target BufferDesc: length, maxLength/reserved(16), offset(32)
    put16(msg, targetLen);
    put16(msg, 0);            // reserved/maxLen for target desc
    put32(msg, targetOff);
    // flags
    put32(msg, flags);
    // 8-byte challenge
    for (int i = 0; i < 8; ++i) msg.push_back(payload && payloadLen > (size_t)i
                                                  ? payload[i] : 0);
    // reserved 8 bytes (present when NEGOTIATE_TARGET)
    for (int i = 0; i < 8; ++i) msg.push_back(0);
    // targetInfo BufferDesc: length, reserved(16), offset(32)
    put16(msg, targetInfoLen);
    put16(msg, 0);
    put32(msg, targetInfoOff);
    // append remaining payload as the data region referenced by descriptors
    if (payload && payloadLen > 0) {
      for (size_t i = 0; i < payloadLen; ++i) msg.push_back(payload[i]);
    }

    // base64-encode via the project's own API so the full challenge flows
    // through fromBase64() -> parseChallengeMessage() unmodified.
    std::string b64;
    catchExceptions([&] {
      // Build an HTTP response carrying this NTLM challenge and drive the
      // real public path. Encode with Poco's own toBase64 if available via
      // HTTPCredentials path; here we embed raw bytes through base64.
      // Use a minimal manual base64 to keep it dependency-free but valid.
      static const char tbl[] =
          "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
      std::string &out = b64;
      size_t n = msg.size();
      for (size_t i = 0; i < n; i += 3) {
        unsigned v = msg[i] << 16;
        int rem = (int)(n - i);
        if (rem > 1) v |= msg[i + 1] << 8;
        if (rem > 2) v |= msg[i + 2];
        out.push_back(tbl[(v >> 18) & 0x3f]);
        out.push_back(tbl[(v >> 12) & 0x3f]);
        out.push_back(rem > 1 ? tbl[(v >> 6) & 0x3f] : '=');
        out.push_back(rem > 2 ? tbl[v & 0x3f] : '=');
      }
    });

    catchExceptions([&] {
      std::string resp;
      resp += "HTTP/1.1 401 Unauthorized\r\n";
      resp += "Host: localhost\r\n";
      resp += "WWW-Authenticate: NTLM " + b64 + "\r\n";
      resp += "\r\n";

      MemoryInputStream stream(resp.data(), resp.size());
      Net::HTTPResponse response;
      response.read(stream);

      Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
      request.setHost("localhost");

      Net::HTTPCredentials creds;
      creds.setUsername("user");
      creds.setPassword("pass");
      // Drives HTTPNTLMCredentials::createNTLMMessage ->
      // NTLMCredentials::parseChallengeMessage with the targetInfo branch.
      creds.authenticate(request, response);
    });
  }

  return 0;
}