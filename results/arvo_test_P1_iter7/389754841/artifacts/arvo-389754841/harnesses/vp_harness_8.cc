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

// little-endian emit helpers
static void put32(std::vector<unsigned char> &v, Poco::UInt32 x) {
  v.push_back((unsigned char)(x & 0xff));
  v.push_back((unsigned char)((x >> 8) & 0xff));
  v.push_back((unsigned char)((x >> 16) & 0xff));
  v.push_back((unsigned char)((x >> 24) & 0xff));
}
static void put16(std::vector<unsigned char> &v, Poco::UInt16 x) {
  v.push_back((unsigned char)(x & 0xff));
  v.push_back((unsigned char)((x >> 8) & 0xff));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ------------------------------------------------------------------
  // Route A: anchor path — feed (data, size) as an HTTP response exactly
  // the way the reference harness does, so the recorded PoC remains valid
  // and the generic parse is still exercised before we diverge.
  // ------------------------------------------------------------------
  catchExceptions([&] {
    NullOutputStream null;
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Net::HTTPRequest::HOST, "example.com"));

    Net::HTTPCredentials creds;
    creds.authenticate(request, response);
  });

  // ------------------------------------------------------------------
  // Route B (H2): build an NTLM CHALLENGE message in-harness with the
  // NEGOTIATE_UNICODE flag set and a fuzz-controlled TargetName BufferDesc
  // (offset / length / reserved) that can overflow the bound check, so
  // parseChallengeMessage takes the TextConverter::convert branch on an
  // out-of-bounds target pointer. We synthesise the full HTTP response
  // so HTTPCredentials::authenticate -> HTTPNTLMCredentials::authenticate
  // -> createNTLMMessage -> parseChallengeMessage runs this variant.
  // ------------------------------------------------------------------

  // Carve the controlling fields directly from the fuzz bytes.
  // 14 bytes: targetLen(2) targetMax(2) targetOff(4) targetReserved(4)
  //           + 2 extra flag-override bytes.  Give libFuzzer the whole range.
  if (size >= 14) {
    Poco::UInt16 tgtLen = (Poco::UInt16)(data[0] | (data[1] << 8));
    Poco::UInt16 tgtMax = (Poco::UInt16)(data[2] | (data[3] << 8));
    Poco::UInt32 tgtOff = (Poco::UInt32)data[4] | ((Poco::UInt32)data[5] << 8) |
                          ((Poco::UInt32)data[6] << 16) |
                          ((Poco::UInt32)data[7] << 24);
    Poco::UInt32 tgtReserved = (Poco::UInt32)data[8] |
                               ((Poco::UInt32)data[9] << 8) |
                               ((Poco::UInt32)data[10] << 16) |
                               ((Poco::UInt32)data[11] << 24);
    Poco::UInt16 flagExtra = (Poco::UInt16)(data[12] | (data[13] << 8));

    // NTLM flag bits.
    const Poco::UInt32 NEGOTIATE_UNICODE  = 0x00000001u;
    const Poco::UInt32 NEGOTIATE_NTLM2KEY = 0x00080000u;
    const Poco::UInt32 NEGOTIATE_TARGET   = 0x00020000u;

    // Base flags: always UNICODE (forces the convert branch) + NTLM2 key
    // (so createNTLMMessage does not early-throw before using target).
    Poco::UInt32 flags = NEGOTIATE_UNICODE | NEGOTIATE_NTLM2KEY;
    // Let the fuzzer flip the NEGOTIATE_TARGET bit too, varying layout.
    flags |= ((Poco::UInt32)flagExtra << 16);
    flags |= NEGOTIATE_UNICODE; // keep UNICODE pinned regardless of extra

    std::vector<unsigned char> msg;
    // Signature "NTLMSSP\0"
    msg.push_back('N'); msg.push_back('T'); msg.push_back('L');
    msg.push_back('M'); msg.push_back('S'); msg.push_back('S');
    msg.push_back('P'); msg.push_back(0x00);
    // Message type = 2 (CHALLENGE)
    put32(msg, 2);
    // TargetName BufferDesc: length, maxLength(reserved), offset
    put16(msg, tgtLen);
    put16(msg, tgtMax);
    put32(msg, tgtOff);
    // NOTE: readBufferDesc reads length(2) maxLength/reserved(2) offset(4).
    // The 'reserved' field used in the UNICODE path (targetDesc.reserved)
    // is the maxLength we set as tgtMax above; also fold fuzz bytes in:
    // (tgtMax already carries data[2..3], giving reserved==0 or not.)
    (void)tgtReserved;
    // flags
    put32(msg, flags);
    // challenge (8 bytes)
    for (int i = 0; i < 8; ++i)
      msg.push_back(data[(14 + i) % size]);
    // If NEGOTIATE_TARGET is set, parse expects a reserved UInt64 then a
    // TargetInfo BufferDesc. Provide them so the parser does not stop early.
    if (flags & NEGOTIATE_TARGET) {
      for (int i = 0; i < 8; ++i) msg.push_back(0x00); // reserved UInt64
      // TargetInfo BufferDesc (length 0 so it stays out of the way,
      // offset within bounds).
      put16(msg, 0);
      put16(msg, 0);
      put32(msg, (Poco::UInt32)msg.size() + 4);
    }
    // Append some trailing payload so there is an in-buffer region too,
    // letting small offsets land inside and large ones overflow.
    size_t trail = size > 14 ? (size - 14) : 0;
    for (size_t i = 0; i < trail && i < 64; ++i)
      msg.push_back(data[14 + i]);

    catchExceptions([&] {
      // Encode via the real library so the HTTP layer re-decodes it the
      // same way the production path would.
      std::string b64 = Net::NTLMCredentials::toBase64(msg);

      // Build a synthetic HTTP response carrying the NTLM challenge.
      std::string raw =
          "HTTP/1.1 401 Unauthorized\r\n"
          "WWW-Authenticate: NTLM " + b64 + "\r\n"
          "Host: example.com\r\n"
          "\r\n";

      MemoryInputStream rstream(raw.data(), raw.size());
      Net::HTTPResponse response;
      response.read(rstream);

      Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
      request.setHost("example.com");

      Net::HTTPCredentials creds;
      creds.setUsername("user");
      creds.setPassword("pass");
      // Drives HTTPCredentials::authenticate -> isNTLMCredentials ->
      // HTTPNTLMCredentials::authenticate -> createNTLMMessage ->
      // fromBase64 -> parseChallengeMessage (UNICODE convert branch).
      creds.authenticate(request, response);
    });

    // Route B2: also exercise parseChallengeMessage directly on the same
    // crafted buffer, reaching readBufferDesc + convert without the HTTP
    // wrapping (a shorter, distinct call path into the same site).
    catchExceptions([&] {
      Net::NTLMCredentials::ChallengeMessage challenge;
      if (!msg.empty()) {
        Net::NTLMCredentials::parseChallengeMessage(&msg[0], msg.size(),
                                                    challenge);
      }
    });
  }

  return 0;
}