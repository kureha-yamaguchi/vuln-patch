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

// Build a minimal NTLM CHALLENGE message container in-harness, splicing
// fuzzer-controlled BufferDesc offset/length fields into the positions that
// drive NTLMCredentials::parseChallengeMessage's unchecked arithmetic.
//
// Layout (NTLM type-2 challenge, little-endian):
//   [0..6]   "NTLMSSP"           (7 bytes signature)
//   [7]      0x00                (zero terminator)
//   [8..11]  0x00000002          (NTLM_MESSAGE_TYPE_CHALLENGE)
//   [12..13] target length       (UInt16)
//   [14..15] target maxlen       (UInt16)
//   [16..19] target offset       (UInt32)
//   [20..23] flags               (UInt32)
//   [24..31] challenge           (8 bytes)
//   -- if NEGOTIATE_TARGET flag set --
//   [32..39] reserved            (UInt64)
//   [40..41] targetInfo length   (UInt16)
//   [42..43] targetInfo maxlen   (UInt16)
//   [44..47] targetInfo offset   (UInt32)
static void putU16(std::vector<unsigned char>& b, size_t pos, uint16_t v) {
  b[pos] = (unsigned char)(v & 0xff);
  b[pos + 1] = (unsigned char)((v >> 8) & 0xff);
}
static void putU32(std::vector<unsigned char>& b, size_t pos, uint32_t v) {
  b[pos] = (unsigned char)(v & 0xff);
  b[pos + 1] = (unsigned char)((v >> 8) & 0xff);
  b[pos + 2] = (unsigned char)((v >> 16) & 0xff);
  b[pos + 3] = (unsigned char)((v >> 24) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  NullOutputStream null;

  // ----------------------------------------------------------------------
  // ROUTE 1 (new): construct an NTLM challenge buffer directly and drive the
  // public NTLMCredentials::parseChallengeMessage with attacker-controlled
  // BufferDesc offset/length fields, exercising the unchecked
  //   offset + length > size
  // arithmetic (integer overflow / small-length-huge-offset) that feeds
  // TextConverter/UTF16Encoding::queryConvert an out-of-range pointer+length.
  //
  // Carve the controlling fields explicitly from the fuzz bytes and hand the
  // fuzzer the FULL range (no clamping) so it can discover the overflow
  // variant (targetInfo branch, NEGOTIATE_TARGET set) the HTTP PoC does not.
  // ----------------------------------------------------------------------
  catchExceptions([&] {
    if (size < 16) return;

    // Controlling fields from the first bytes.
    uint32_t flags        = ((uint32_t)data[0]) | ((uint32_t)data[1] << 8) |
                            ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
    uint16_t targetLen    = (uint16_t)(((uint32_t)data[4]) | ((uint32_t)data[5] << 8));
    uint32_t targetOff    = ((uint32_t)data[6]) | ((uint32_t)data[7] << 8) |
                            ((uint32_t)data[8] << 16) | ((uint32_t)data[9] << 24);
    uint16_t targetInfoLen= (uint16_t)(((uint32_t)data[10]) | ((uint32_t)data[11] << 8));
    uint32_t targetInfoOff= ((uint32_t)data[12]) | ((uint32_t)data[13] << 8) |
                            ((uint32_t)data[14] << 16) |
                            (size > 15 ? ((uint32_t)data[15] << 24) : 0);

    // Remaining bytes become the trailing payload region that offsets may
    // (incorrectly) point into or past.
    const uint8_t *payload = data + 16;
    size_t payloadLen = size - 16;

    // Assemble challenge: header (48 bytes covers both branches) + payload.
    std::vector<unsigned char> buf;
    buf.resize(48 + payloadLen, 0);

    static const char sig[8] = {'N','T','L','M','S','S','P','\0'};
    std::memcpy(&buf[0], sig, 8);
    putU32(buf, 8, 2); // NTLM_MESSAGE_TYPE_CHALLENGE

    // target BufferDesc
    putU16(buf, 12, targetLen);
    putU16(buf, 14, targetLen);
    putU32(buf, 16, targetOff);

    // flags
    putU32(buf, 20, flags);

    // challenge (8 bytes) left zero-ish; copy some payload if available
    for (size_t i = 0; i < 8 && i < payloadLen; ++i) buf[24 + i] = payload[i];

    // reserved (8 bytes @32) left zero.

    // targetInfo BufferDesc @40 (only parsed if NEGOTIATE_TARGET set)
    putU16(buf, 40, targetInfoLen);
    putU16(buf, 42, targetInfoLen);
    putU32(buf, 44, targetInfoOff);

    // Splice remaining payload bytes after the header.
    for (size_t i = 0; i < payloadLen; ++i) buf[48 + i] = payload[i];

    NTLMCredentials::ChallengeMessage msg;
    bool ok = NTLMCredentials::parseChallengeMessage(&buf[0], buf.size(), msg);

    if (ok) {
      // Drive the parsed (possibly mis-sized) state through the later
      // TextConverter-using and hash/response generators -- a second family
      // of decode/consume sites distinct from the first convert call.
      std::vector<unsigned char> nonce = NTLMCredentials::createNonce();
      Poco::UInt64 ts = NTLMCredentials::createTimestamp();
      std::vector<unsigned char> hash =
          NTLMCredentials::createNTLMv2Hash("user", msg.target, "pass");
      std::vector<unsigned char> lm =
          NTLMCredentials::createLMv2Response(hash, msg.challenge, nonce);
      std::vector<unsigned char> resp =
          NTLMCredentials::createNTLMv2Response(hash, msg.challenge, nonce,
                                                msg.targetInfo, ts);
      std::string b64 = NTLMCredentials::toBase64(resp);
      (void)b64;
      (void)lm;
    }
  });

  // ----------------------------------------------------------------------
  // ROUTE 2 (anchor): keep the reference harness's bytes->API mapping so the
  // recorded PoC (a full HTTP response with a WWW-Authenticate: NTLM header)
  // remains a valid seed and still reaches the original site via the public
  // HTTPCredentials::authenticate path.
  // ----------------------------------------------------------------------
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Net::HTTPRequest::HOST));

    Net::HTTPCredentials creds;
    creds.authenticate(request, response);
  });

  return 0;
}