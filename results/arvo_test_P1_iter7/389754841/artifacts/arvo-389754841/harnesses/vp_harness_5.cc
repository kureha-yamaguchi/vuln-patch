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

// Minimal base64 encoder (RFC 4648) so we can splice a raw crafted NTLM
// challenge into a WWW-Authenticate / Proxy-Authenticate header value.
// We only ENCODE here; the library does the DECODE (fromBase64) and the
// vulnerable parse. Not re-implementing any project API.
static std::string b64encode(const std::vector<unsigned char> &in) {
  static const char tbl[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  size_t i = 0;
  while (i + 3 <= in.size()) {
    unsigned v = (in[i] << 16) | (in[i + 1] << 8) | in[i + 2];
    out.push_back(tbl[(v >> 18) & 63]);
    out.push_back(tbl[(v >> 12) & 63]);
    out.push_back(tbl[(v >> 6) & 63]);
    out.push_back(tbl[v & 63]);
    i += 3;
  }
  size_t rem = in.size() - i;
  if (rem == 1) {
    unsigned v = in[i] << 16;
    out.push_back(tbl[(v >> 18) & 63]);
    out.push_back(tbl[(v >> 12) & 63]);
    out.push_back('=');
    out.push_back('=');
  } else if (rem == 2) {
    unsigned v = (in[i] << 16) | (in[i + 1] << 8);
    out.push_back(tbl[(v >> 18) & 63]);
    out.push_back(tbl[(v >> 12) & 63]);
    out.push_back(tbl[(v >> 6) & 63]);
    out.push_back('=');
  }
  return out;
}

static void putU16(std::vector<unsigned char> &b, uint16_t v) {
  b.push_back((unsigned char)(v & 0xff));
  b.push_back((unsigned char)((v >> 8) & 0xff));
}
static void putU32(std::vector<unsigned char> &b, uint32_t v) {
  b.push_back((unsigned char)(v & 0xff));
  b.push_back((unsigned char)((v >> 8) & 0xff));
  b.push_back((unsigned char)((v >> 16) & 0xff));
  b.push_back((unsigned char)((v >> 24) & 0xff));
}

// Build a raw NTLM Type-2 (CHALLENGE) message with ATTACKER-CONTROLLED
// BufferDesc offset/length fields carved from fuzz bytes. The structure must
// match what parseChallengeMessage() reads:
//   7 bytes "NTLMSSP" + 1 zero byte + UInt32 type(==2)
//   targetDesc: UInt16 length, UInt16 maxlen(reserved), UInt32 offset
//   UInt32 flags
//   8 bytes challenge
//   [if NEGOTIATE_TARGET]  UInt64 reserved + targetInfoDesc(len,max,off)
// We deliberately do NOT clamp offset/length -> the whole range is handed to
// the library so the overflow-prone bound check is exercised.
static std::vector<unsigned char> buildChallenge(const uint8_t *d, size_t n) {
  std::vector<unsigned char> msg;
  const char *sig = "NTLMSSP";
  for (int i = 0; i < 7; ++i) msg.push_back((unsigned char)sig[i]);
  msg.push_back(0x00);
  putU32(msg, 2); // NTLM_MESSAGE_TYPE_CHALLENGE

  // Carve controlling fields from the fuzz input.
  uint16_t tLen = 0, tMax = 0;
  uint32_t tOff = 0, flags = 0;
  uint16_t tiLen = 0, tiMax = 0;
  uint32_t tiOff = 0;
  size_t p = 0;
  auto rd16 = [&](uint16_t &o) {
    if (p + 2 <= n) { o = (uint16_t)(d[p] | (d[p + 1] << 8)); p += 2; }
  };
  auto rd32 = [&](uint32_t &o) {
    if (p + 4 <= n) {
      o = (uint32_t)(d[p] | (d[p + 1] << 8) | (d[p + 2] << 16) |
                     ((uint32_t)d[p + 3] << 24));
      p += 4;
    }
  };
  rd16(tLen); rd16(tMax); rd32(tOff);
  rd32(flags);
  rd16(tiLen); rd16(tiMax); rd32(tiOff);

  // targetDesc
  putU16(msg, tLen);
  putU16(msg, tMax);
  putU32(msg, tOff);

  putU32(msg, flags);

  // 8-byte challenge
  for (int i = 0; i < 8; ++i)
    msg.push_back((unsigned char)(p + i < n ? d[p + i] : 0));
  p += 8;

  // NTLM_FLAG_NEGOTIATE_TARGET is 0x00000004 in the parser's logic path
  const uint32_t NEGOTIATE_TARGET = 0x00000004u;
  if (flags & NEGOTIATE_TARGET) {
    // UInt64 reserved
    for (int i = 0; i < 8; ++i) msg.push_back(0);
    // targetInfoDesc
    putU16(msg, tiLen);
    putU16(msg, tiMax);
    putU32(msg, tiOff);
  }

  // Append remaining fuzz bytes as trailing payload so a small, legitimate
  // target buffer can live inside the message when offsets are sane.
  for (size_t i = p; i < n && msg.size() < 4096; ++i) msg.push_back(d[i]);
  return msg;
}

// Compose an HTTP response stream carrying the crafted NTLM challenge in a
// chosen auth header (WWW-Authenticate vs Proxy-Authenticate).
static std::string buildResponseStream(const std::string &headerName,
                                       const std::string &b64) {
  std::string s;
  s += "HTTP/1.1 401 Unauthorized\r\n";
  s += headerName;
  s += ": NTLM ";
  s += b64;
  s += "\r\n";
  s += "Host: example.com\r\n";
  s += "\r\n";
  return s;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  NullOutputStream null;

  // --- Anchor: PoC's own bytes-to-API mapping (raw stream -> HTTPResponse ->
  //     HTTPCredentials::authenticate). Keeps the recorded seed valid. ---
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost("example.com");

    Net::HTTPCredentials creds("user", "pass");
    creds.authenticate(request, response);
  });

  // --- New route: build the NTLM challenge CONTAINER in the harness with
  //     attacker-controlled BufferDesc offset/length, encode it, splice it
  //     into Proxy-Authenticate, and drive proxyAuthenticate(). This reaches
  //     parseChallengeMessage via the PROXY dispatch path (a different public
  //     entry than the anchor) with the overflow-prone bounds fully fuzzed. ---
  if (size >= 1) {
    std::vector<unsigned char> raw = buildChallenge(data, size);
    std::string b64 = b64encode(raw);

    // Metamorphic / classification oracle: isNTLMCredentials vs the other
    // classifiers must be mutually exclusive for a well-formed scheme token.
    {
      Net::HTTPCredentials c;
      std::string hdr = "NTLM " + b64;
      bool isN = Net::HTTPCredentials::isNTLMCredentials(hdr);
      bool isB = Net::HTTPCredentials::isBasicCredentials(hdr);
      bool isD = Net::HTTPCredentials::isDigestCredentials(hdr);
      if (isN && (isB || isD)) {
        fprintf(stderr,
                "[oracle:scheme-exclusive] 'NTLM ...' matched multiple "
                "credential schemes (N=%d B=%d D=%d)\n",
                (int)isN, (int)isB, (int)isD);
        std::abort();
      }
    }

    // Route A: Proxy-Authenticate -> proxyAuthenticate (proxy dispatch).
    catchExceptions([&] {
      std::string stext =
          buildResponseStream("Proxy-Authenticate", b64);
      MemoryInputStream stream(stext.data(), stext.size());
      Net::HTTPResponse response;
      response.read(stream);

      Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
      request.setHost("proxy.example.com");

      Net::HTTPCredentials creds("u", "p");
      creds.proxyAuthenticate(request, response);
    });

    // Route B: WWW-Authenticate with our crafted container (same entry as
    // anchor, but container built here so the fuzzer starts inside the NTLM
    // dialect instead of discovering it; the NEGOTIATE_TARGET / targetInfo
    // branch is now reachable directly).
    catchExceptions([&] {
      std::string stext =
          buildResponseStream("WWW-Authenticate", b64);
      MemoryInputStream stream(stext.data(), stext.size());
      Net::HTTPResponse response;
      response.read(stream);

      Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
      request.setHost("example.com");

      Net::HTTPCredentials creds("user2", "pass2");
      creds.authenticate(request, response);
    });
  }

  return 0;
}