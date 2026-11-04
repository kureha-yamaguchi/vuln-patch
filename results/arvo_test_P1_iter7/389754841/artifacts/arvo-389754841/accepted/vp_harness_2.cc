#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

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

// Base64 alphabet, standard.
static const char kB64[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static std::string b64encode(const unsigned char *p, size_t n) {
  std::string out;
  out.reserve(((n + 2) / 3) * 4);
  size_t i = 0;
  for (; i + 3 <= n; i += 3) {
    unsigned v = (p[i] << 16) | (p[i + 1] << 8) | p[i + 2];
    out.push_back(kB64[(v >> 18) & 0x3F]);
    out.push_back(kB64[(v >> 12) & 0x3F]);
    out.push_back(kB64[(v >> 6) & 0x3F]);
    out.push_back(kB64[v & 0x3F]);
  }
  size_t rem = n - i;
  if (rem == 1) {
    unsigned v = p[i] << 16;
    out.push_back(kB64[(v >> 18) & 0x3F]);
    out.push_back(kB64[(v >> 12) & 0x3F]);
    out.push_back('=');
    out.push_back('=');
  } else if (rem == 2) {
    unsigned v = (p[i] << 16) | (p[i + 1] << 8);
    out.push_back(kB64[(v >> 18) & 0x3F]);
    out.push_back(kB64[(v >> 12) & 0x3F]);
    out.push_back(kB64[(v >> 6) & 0x3F]);
    out.push_back('=');
  }
  return out;
}

template <class F>
static void catchExceptions(const F &func) {
  try {
    func();
  } catch (const std::exception &) {
  }
}

// Build a raw NTLMSSP type-2 CHALLENGE message, splicing fuzzer-controlled
// offset/length fields into the BufferDescs so the fuzzer can drive the
// overflow-prone bound checks in parseChallengeMessage along the TargetInfo
// and UNICODE paths that the recorded PoC did not exercise.
static std::string buildNtlmChallengeBase64(const uint8_t *data, size_t size) {
  // Need at least: targetDesc(8) + flags(4) + targetInfoDesc(8) + payload.
  // Carve the controlling fields explicitly from the front of the input.
  if (size < 24) return std::string();

  // Little-endian helpers over the fuzz bytes.
  auto u16 = [&](size_t off) -> uint16_t {
    return (uint16_t)(data[off] | (data[off + 1] << 8));
  };
  auto u32 = [&](size_t off) -> uint32_t {
    return (uint32_t)(data[off] | (data[off + 1] << 8) | (data[off + 2] << 16) |
                      ((uint32_t)data[off + 3] << 24));
  };

  // Controlling fields (given full range - NOT clamped to safe values).
  uint16_t tn_len = u16(0);
  uint16_t tn_maxlen = u16(2);
  uint32_t tn_off = u32(4);
  uint32_t flags = u32(8);
  uint16_t ti_len = u16(12);
  uint16_t ti_maxlen = u16(14);
  uint32_t ti_off = u32(16);

  // The remainder is the payload appended after the fixed header area.
  const uint8_t *payload = data + 20;
  size_t payload_len = size - 20;

  std::string msg;
  // Signature "NTLMSSP\0" (8 bytes).
  msg.append("NTLMSSP", 7);
  msg.push_back('\0');
  // Message type = 2 (CHALLENGE), little-endian UInt32.
  msg.push_back(0x02);
  msg.push_back(0x00);
  msg.push_back(0x00);
  msg.push_back(0x00);

  auto put16 = [&](uint16_t v) {
    msg.push_back((char)(v & 0xFF));
    msg.push_back((char)((v >> 8) & 0xFF));
  };
  auto put32 = [&](uint32_t v) {
    msg.push_back((char)(v & 0xFF));
    msg.push_back((char)((v >> 8) & 0xFF));
    msg.push_back((char)((v >> 16) & 0xFF));
    msg.push_back((char)((v >> 24) & 0xFF));
  };

  // TargetName BufferDesc: length, maxlen, offset.
  put16(tn_len);
  put16(tn_maxlen);
  put32(tn_off);

  // Negotiate flags.
  put32(flags);

  // Server challenge (8 bytes).
  for (int i = 0; i < 8; ++i) msg.push_back((char)(0x41 + i));

  // If NEGOTIATE_TARGET is set, parseChallengeMessage reads a reserved UInt64
  // then the TargetInfo BufferDesc. Emit them unconditionally so the fuzzer
  // can toggle the flag bit and reach that branch.
  // reserved UInt64 (8 bytes)
  for (int i = 0; i < 8; ++i) msg.push_back((char)0x00);
  // TargetInfo BufferDesc: length, maxlen, offset.
  put16(ti_len);
  put16(ti_maxlen);
  put32(ti_off);

  // Append fuzzer-owned payload (what offsets would legitimately point at,
  // but offsets are attacker-controlled so may point far outside this).
  msg.append(reinterpret_cast<const char *>(payload), payload_len);

  return b64encode(reinterpret_cast<const unsigned char *>(msg.data()),
                   msg.size());
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  NullOutputStream null;

  // Route A (ANCHOR, matching the reference harness' bytes-to-API mapping):
  // drive the raw bytes through HTTPResponse parsing + HTTPCredentials, which
  // is how the recorded PoC reaches parseChallengeMessage. Keep this so the
  // seeded PoC still exercises the known path on the vulnerable build.
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Net::HTTPRequest::HOST, "example"));

    Net::HTTPCredentials creds;
    creds.authenticate(request, response);
    creds.proxyAuthenticate(request, response);
  });

  // Route B (NEW ROUTE): construct a well-formed HTTP response whose
  // WWW-Authenticate: NTLM <base64> value carries an NTLMSSP CHALLENGE that we
  // build in-harness, splicing fuzzer-controlled BufferDesc offset/length and
  // flags directly into the fields that matter. This starts the fuzzer INSIDE
  // the NTLM dialect (valid signature, type=2, valid base64) instead of making
  // it rediscover the framing, and lets it drive the TargetInfo / UNICODE
  // branches of parseChallengeMessage that the recorded PoC did not. The whole
  // response is synthesised here, then fed through the real public API
  // (HTTPCredentials::authenticate / proxyAuthenticate), which call
  // HTTPNTLMCredentials::createNTLMMessage -> parseChallengeMessage.
  std::string b64 = buildNtlmChallengeBase64(data, size);
  if (!b64.empty()) {
    // WWW-Authenticate path -> authenticate()
    catchExceptions([&] {
      std::string raw =
          "HTTP/1.1 401 Unauthorized\r\n"
          "Host: example\r\n"
          "WWW-Authenticate: NTLM " + b64 + "\r\n"
          "\r\n";
      MemoryInputStream stream(raw.data(), raw.size());
      Net::HTTPResponse response;
      response.read(stream);

      Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
      request.setHost("example");

      Net::HTTPCredentials creds("user", "pass");
      creds.authenticate(request, response);
    });

    // Proxy-Authenticate path -> proxyAuthenticate() (a different dispatch
    // entry into the same NTLM region, sharing the vulnerable parser).
    catchExceptions([&] {
      std::string raw =
          "HTTP/1.1 407 Proxy Authentication Required\r\n"
          "Host: example\r\n"
          "Proxy-Authenticate: NTLM " + b64 + "\r\n"
          "\r\n";
      MemoryInputStream stream(raw.data(), raw.size());
      Net::HTTPResponse response;
      response.read(stream);

      Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
      request.setHost("example");

      Net::HTTPCredentials creds;
      creds.setUsername("user");
      creds.setPassword("pass");
      creds.proxyAuthenticate(request, response);
    });
  }

  return 0;
}