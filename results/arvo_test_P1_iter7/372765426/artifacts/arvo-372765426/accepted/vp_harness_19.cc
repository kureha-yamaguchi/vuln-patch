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
#include "Poco/Net/NTLMCredentials.h"
#include "Poco/NullStream.h"

using namespace Poco;

template <class F>
static void catchExceptions(const F &func) {
  try {
    func();
  } catch (const std::exception &) {
  }
}

// NTLM constants mirrored from the library semantics (values are fixed by the
// protocol; we only emit them so the parser takes the UTF-16 decode branch).
static const char NTLMSSP_SIG[8] = {'N','T','L','M','S','S','P','\0'};
static const uint32_t MSG_TYPE_CHALLENGE = 2;
static const uint32_t FLAG_UNICODE       = 0x00000001;
static const uint32_t FLAG_TARGET        = 0x00000004;
static const uint32_t FLAG_NTLM2_KEY     = 0x00080000;

static void put32le(std::vector<unsigned char>& b, uint32_t v) {
  b.push_back((unsigned char)(v & 0xff));
  b.push_back((unsigned char)((v >> 8) & 0xff));
  b.push_back((unsigned char)((v >> 16) & 0xff));
  b.push_back((unsigned char)((v >> 24) & 0xff));
}
static void put16le(std::vector<unsigned char>& b, uint16_t v) {
  b.push_back((unsigned char)(v & 0xff));
  b.push_back((unsigned char)((v >> 8) & 0xff));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ---- NEW ROUTE: build an NTLM type-2 challenge buffer in the harness,
  // carve attacker-controlled BufferDesc offset/length from fuzz bytes, then
  // base64-encode via NTLMCredentials::toBase64 and drive it through the HTTP
  // credential path.  This splices the fuzzer directly into the right dialect
  // and hands queryConvert a length that can exceed the real buffer end.
  if (size >= 16) {
    // Carve controlling fields (give libFuzzer the whole range; no clamping).
    uint16_t targetLen    = (uint16_t)((data[0]  << 8) | data[1]);
    uint16_t targetOff    = (uint16_t)((data[2]  << 8) | data[3]);
    uint16_t tiLen        = (uint16_t)((data[4]  << 8) | data[5]);
    uint16_t tiOff        = (uint16_t)((data[6]  << 8) | data[7]);
    uint32_t extraFlags   = ((uint32_t)data[8] << 24) |
                            ((uint32_t)data[9] << 16) |
                            ((uint32_t)data[10] << 8) |
                            ((uint32_t)data[11]);
    const uint8_t *payload = data + 12;
    size_t payloadLen = size - 12;

    // splitUsername — not exercised by any accepted harness; real pre-work.
    catchExceptions([&] {
      std::string userdom((const char*)payload,
                          payloadLen > 32 ? 32 : payloadLen);
      std::string u, d;
      Net::NTLMCredentials::splitUsername(userdom, u, d);
    });

    catchExceptions([&] {
      std::vector<unsigned char> msg;
      // Signature: "NTLMSSP\0" (8 bytes)
      for (int i = 0; i < 8; ++i) msg.push_back((unsigned char)NTLMSSP_SIG[i]);
      // Message type (4 bytes LE)
      put32le(msg, MSG_TYPE_CHALLENGE);
      // Target name BufferDesc: length(2), maxLength(2), offset(4)
      put16le(msg, targetLen);
      put16le(msg, targetLen);
      put32le(msg, targetOff);
      // Flags: always take unicode path; let fuzzer add TARGET/NTLM2 bits.
      uint32_t flags = FLAG_UNICODE | FLAG_NTLM2_KEY |
                       (extraFlags & (FLAG_TARGET | FLAG_NTLM2_KEY));
      put32le(msg, flags);
      // Challenge (8 bytes)
      for (int i = 0; i < 8; ++i)
        msg.push_back(payloadLen > (size_t)i ? payload[i] : 0);
      // If TARGET negotiated, parser reads an 8-byte reserved + targetInfo desc.
      if (flags & FLAG_TARGET) {
        put32le(msg, 0);          // reserved low
        put32le(msg, 0);          // reserved high
        put16le(msg, tiLen);      // targetInfo length
        put16le(msg, tiLen);      // targetInfo maxLength
        put32le(msg, tiOff);      // targetInfo offset
      } else {
        (void)tiLen; (void)tiOff;
      }
      // Append remaining payload as the (undersized/degenerate) data region so
      // that offset/length can point past the real buffer end.
      for (size_t i = 8; i < payloadLen; ++i) msg.push_back(payload[i]);

      // Base64-encode via the real library API (route-in function).
      std::string b64 = Net::NTLMCredentials::toBase64(msg);

      // Build a synthetic HTTP response carrying this NTLM challenge and drive
      // it through the public credential path, reaching createNTLMMessage.
      std::string resp =
          "HTTP/1.1 401 Unauthorized\r\n"
          "WWW-Authenticate: NTLM " + b64 + "\r\n"
          "\r\n";

      MemoryInputStream rstream(resp.data(), resp.size());
      Net::HTTPResponse response;
      response.read(rstream);

      Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
      request.setHost("example.com");

      Net::HTTPCredentials creds;
      creds.authenticate(request, response);
    });
  }

  // ---- ANCHOR: keep the reference harness bytes-to-API mapping so the
  // recorded PoC remains a valid seed (raw HTTP response text -> HTTPResponse).
  NullOutputStream null;
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Net::HTTPRequest::HOST, "example.com"));

    Net::HTTPCredentials creds;
    creds.authenticate(request, response);
  });

  return 0;
}