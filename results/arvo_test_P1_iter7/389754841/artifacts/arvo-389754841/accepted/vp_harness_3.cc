#include "Poco/MemoryStream.h"
#include "Poco/Net/EscapeHTMLStream.h"
#include "Poco/Net/HTMLForm.h"
#include "Poco/Net/HTTPCredentials.h"
#include "Poco/Net/HTTPRequest.h"
#include "Poco/Net/HTTPResponse.h"
#include "Poco/Net/OAuth10Credentials.h"
#include "Poco/Net/OAuth20Credentials.h"
#include "Poco/NullStream.h"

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

// Minimal base64 encoder (standard alphabet, with padding) so that the
// scaffolded NTLM type-2 message decodes back via the library's fromBase64.
static std::string b64encode(const std::vector<unsigned char> &in) {
  static const char tbl[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  size_t i = 0;
  while (i + 2 < in.size()) {
    unsigned n = (in[i] << 16) | (in[i + 1] << 8) | in[i + 2];
    out.push_back(tbl[(n >> 18) & 0x3F]);
    out.push_back(tbl[(n >> 12) & 0x3F]);
    out.push_back(tbl[(n >> 6) & 0x3F]);
    out.push_back(tbl[n & 0x3F]);
    i += 3;
  }
  size_t rem = in.size() - i;
  if (rem == 1) {
    unsigned n = in[i] << 16;
    out.push_back(tbl[(n >> 18) & 0x3F]);
    out.push_back(tbl[(n >> 12) & 0x3F]);
    out.push_back('=');
    out.push_back('=');
  } else if (rem == 2) {
    unsigned n = (in[i] << 16) | (in[i + 1] << 8);
    out.push_back(tbl[(n >> 18) & 0x3F]);
    out.push_back(tbl[(n >> 12) & 0x3F]);
    out.push_back(tbl[(n >> 6) & 0x3F]);
    out.push_back('=');
  }
  return out;
}

static void put32le(std::vector<unsigned char> &v, uint32_t x) {
  v.push_back(x & 0xFF);
  v.push_back((x >> 8) & 0xFF);
  v.push_back((x >> 16) & 0xFF);
  v.push_back((x >> 24) & 0xFF);
}
static void put16le(std::vector<unsigned char> &v, uint16_t x) {
  v.push_back(x & 0xFF);
  v.push_back((x >> 8) & 0xFF);
}

// NTLM flag constants (mirrors the values the library uses).
static const uint32_t FLAG_NEGOTIATE_UNICODE = 0x00000001;
static const uint32_t FLAG_NEGOTIATE_TARGET  = 0x00000004;
static const uint32_t FLAG_NEGOTIATE_NTLM2   = 0x00080000; // NTLM2_KEY

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // --------------------------------------------------------------------
  // H4: craft a *valid* NTLMSSP type-2 (CHALLENGE) message with the
  // NTLM2_KEY flag set so parseChallengeMessage returns true and
  // createNTLMMessage proceeds into the downstream hash / response
  // builders (createNTLMv2Hash, createNTLMv2Response,
  // formatAuthenticateMessage) on fuzzer-controlled target / targetInfo.
  //
  // We build the binary message in-memory, keep bufferdescs in-bounds
  // (so the overflow check in parse passes), base64-encode it, and feed
  // it through the public HTTPCredentials::authenticate route via a
  // synthesized HTTP response. The fuzzer owns the target/targetInfo
  // bytes and their lengths within bounds.
  // --------------------------------------------------------------------

  // Carve control bytes from the front; remainder is payload material.
  // Need a few header bytes to decide flags / lengths.
  uint8_t ctl0 = size > 0 ? data[0] : 0;
  uint8_t ctl1 = size > 1 ? data[1] : 0;
  uint8_t ctl2 = size > 2 ? data[2] : 0;
  const uint8_t *payload = size > 3 ? data + 3 : data;
  size_t payloadLen = size > 3 ? size - 3 : 0;

  // Choose target / targetInfo lengths from fuzz bytes, bounded so the
  // offsets we compute stay within the message buffer. The fuzzer still
  // explores degenerate values (0, odd, large-but-in-bounds) here.
  size_t targetLen = ctl1 % (payloadLen + 1);     // 0..payloadLen
  size_t targetInfoLen = ctl2 % (payloadLen + 1); // 0..payloadLen

  // Flags: always set NTLM2_KEY so parse succeeds past the gate.
  // Let fuzz bits toggle UNICODE / TARGET to vary the assign-vs-convert
  // and targetInfo branch selection.
  uint32_t flags = FLAG_NEGOTIATE_NTLM2;
  if (ctl0 & 0x01) flags |= FLAG_NEGOTIATE_UNICODE;
  if (ctl0 & 0x02) flags |= FLAG_NEGOTIATE_TARGET;

  // Build the NTLMSSP CHALLENGE message.
  //   "NTLMSSP\0"              (8 bytes)
  //   type = 2                 (UInt32)
  //   targetDesc BufferDesc    (length u16, maxlen/reserved u16, offset u32)
  //   flags                    (UInt32)
  //   challenge[8]
  //   [if NEGOTIATE_TARGET] reserved (UInt64)
  //   [if NEGOTIATE_TARGET] targetInfoDesc BufferDesc
  //   ... then the target / targetInfo payload bytes at their offsets.
  std::vector<unsigned char> msg;
  msg.insert(msg.end(), {'N', 'T', 'L', 'M', 'S', 'S', 'P', 0});
  put32le(msg, 2); // CHALLENGE

  bool target = (flags & FLAG_NEGOTIATE_TARGET) != 0;

  // Compute the fixed-header size to know where payload bytes begin.
  // header so far: 8 (sig) + 4 (type) = 12
  // + 8 (targetDesc) = 20
  // + 4 (flags) = 24
  // + 8 (challenge) = 32
  // + if target: 8 (reserved) + 8 (targetInfoDesc) = +16
  size_t headerSize = 32 + (target ? 16 : 0);

  // target payload comes right after header; targetInfo after that.
  uint32_t targetOffset = (uint32_t)headerSize;
  uint32_t targetInfoOffset = (uint32_t)(headerSize + targetLen);

  // targetDesc BufferDesc: length(u16) maxlen(u16, "reserved") offset(u32)
  put16le(msg, (uint16_t)targetLen);
  put16le(msg, (uint16_t)targetLen); // maxlen / reserved field
  put32le(msg, targetOffset);

  put32le(msg, flags);

  // challenge[8]: fill from payload (or zero).
  for (size_t i = 0; i < 8; ++i)
    msg.push_back(payloadLen > i ? payload[i] : 0);

  if (target) {
    // reserved UInt64
    for (int i = 0; i < 8; ++i) msg.push_back(0);
    // targetInfo BufferDesc
    put16le(msg, (uint16_t)targetInfoLen);
    put16le(msg, (uint16_t)targetInfoLen);
    put32le(msg, targetInfoOffset);
  }

  // Now append the target payload (targetLen bytes) and targetInfo payload.
  for (size_t i = 0; i < targetLen; ++i)
    msg.push_back(payloadLen > i ? payload[i] : 0x41);
  for (size_t i = 0; i < targetInfoLen; ++i)
    msg.push_back(payloadLen > (i) ? payload[payloadLen > i ? i : 0] : 0x42);

  // These offsets/lengths are all in-bounds by construction, so the
  // overflow check passes and parse reaches the downstream builders.
  std::string b64 = b64encode(msg);

  // Synthesize an HTTP response carrying the NTLM challenge and drive the
  // public authenticate route (HTTPCredentials::authenticate ->
  // HTTPNTLMCredentials::authenticate -> createNTLMMessage ->
  // parseChallengeMessage + createNTLMv2Hash/Response).
  catchExceptions([&] {
    std::string resp =
        "HTTP/1.1 401 Unauthorized\r\n"
        "WWW-Authenticate: NTLM " + b64 + "\r\n"
        "Host: example.com\r\n"
        "\r\n";

    MemoryInputStream stream(resp.data(), resp.size());
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost("example.com");

    Net::HTTPCredentials creds;
    creds.setUsername("user@DOMAIN");
    creds.setPassword("password");
    creds.authenticate(request, response);
    creds.updateAuthInfo(request);
  });

  // Secondary route: feed the ORIGINAL raw bytes through the generic
  // response/authenticate path too, so mutations of the recorded PoC
  // (which is seeded directly) still reach parseChallengeMessage via the
  // unmodified header the PoC uses. This keeps the anchor's bytes->API
  // mapping intact for the seed while the primary route above explores
  // the NTLM2_KEY downstream builders.
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    try {
      request.setHost(response.get(Net::HTTPRequest::HOST));
    } catch (...) {
    }

    Net::HTTPCredentials creds;
    creds.setUsername("user");
    creds.setPassword("pass");
    creds.authenticate(request, response);
  });

  return 0;
}