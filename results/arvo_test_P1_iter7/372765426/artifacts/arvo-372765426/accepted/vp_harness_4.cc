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
#include "Poco/Base64Encoder.h"

#include <sstream>

using namespace Poco;

template <class F>
static void catchExceptions(const F &func) {
  try {
    func();
  } catch (const std::exception &) {
  }
}

// NTLM flags (match NTLMCredentials values)
static const Poco::UInt32 FLAG_UNICODE   = 0x00000001;
static const Poco::UInt32 FLAG_TARGET    = 0x00010000;
static const Poco::UInt32 FLAG_NTLM2_KEY = 0x00080000;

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

static std::string base64(const std::vector<unsigned char>& buf) {
  std::ostringstream oss;
  Poco::Base64Encoder enc(oss);
  enc.write(reinterpret_cast<const char*>(buf.data()), (std::streamsize)buf.size());
  enc.close();
  std::string s = oss.str();
  // strip whitespace/newlines
  std::string out;
  for (char c : s) if (c != '\n' && c != '\r') out.push_back(c);
  return out;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  NullOutputStream null;

  // ---- ANCHOR: reference harness byte-to-API mapping (keeps PoC valid) ----
  // HTTPResponse parsing + HTTPCredentials::authenticate on raw bytes.
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Net::HTTPRequest::HOST, "host"));

    Net::HTTPCredentials creds;
    creds.authenticate(request, response);
    creds.updateAuthInfo(request);
    creds.proxyAuthenticate(request, response);
    creds.updateProxyAuthInfo(request);
  });

  // ---- EXPLORE (H4): build an adversarial NTLM type-2 challenge in-memory,
  // force NEGOTIATE_UNICODE|NTLM2_KEY so createNTLMMessage proceeds past parse
  // into createNTLMv2Hash / createNTLMv2Response, and drive the fuzz bytes into
  // the target / targetInfo descriptor fields (offset/length) which are the
  // controlling fields of the root cause. We own those bytes; do not clamp. ----
  catchExceptions([&] {
    // carve controlling fields from the fuzz bytes
    Poco::UInt16 targetLen   = 0;
    Poco::UInt32 targetOff   = 0;
    Poco::UInt16 tiLen       = 0;
    Poco::UInt32 tiOff       = 0;
    Poco::UInt32 extraFlags  = 0;

    size_t p = 0;
    auto rd16 = [&](Poco::UInt16& out) {
      if (p + 2 <= size) {
        out = (Poco::UInt16)(data[p] | (data[p+1] << 8));
        p += 2;
      }
    };
    auto rd32 = [&](Poco::UInt32& out) {
      if (p + 4 <= size) {
        out = (Poco::UInt32)(data[p] | (data[p+1] << 8) |
                             (data[p+2] << 16) | ((Poco::UInt32)data[p+3] << 24));
        p += 4;
      }
    };
    rd16(targetLen);
    rd32(targetOff);
    rd16(tiLen);
    rd32(tiOff);
    rd32(extraFlags);

    // remaining bytes become the raw challenge payload body (adversarial
    // UTF-16 content, possibly partial surrogate sequences).
    const unsigned char* payload = (p <= size) ? (data + p) : (data + size);
    size_t payloadLen = (p <= size) ? (size - p) : 0;

    // Force unicode + ntlm2 so parse takes UTF-16 decode and createNTLMMessage
    // proceeds to response generation. Add attacker-controlled extra flags
    // (e.g. NEGOTIATE_TARGET to parse targetInfo descriptor).
    Poco::UInt32 flags = FLAG_UNICODE | FLAG_NTLM2_KEY | (extraFlags & FLAG_TARGET);

    std::vector<unsigned char> msg;
    // signature "NTLMSSP\0"
    const char sig[8] = { 'N','T','L','M','S','S','P', 0 };
    for (int i = 0; i < 8; ++i) msg.push_back((unsigned char)sig[i]);
    // message type 2 (challenge)
    put32(msg, 2);
    // target BufferDesc: len, maxLen, offset
    put16(msg, targetLen);
    put16(msg, targetLen);
    put32(msg, targetOff);
    // flags
    put32(msg, flags);
    // challenge (8 bytes)
    for (int i = 0; i < 8; ++i) msg.push_back(0x41);
    if (flags & FLAG_TARGET) {
      // reserved (8 bytes)
      for (int i = 0; i < 8; ++i) msg.push_back(0);
      // targetInfo BufferDesc
      put16(msg, tiLen);
      put16(msg, tiLen);
      put32(msg, tiOff);
    }
    // append the fuzz payload body
    for (size_t i = 0; i < payloadLen; ++i) msg.push_back(payload[i]);

    std::string b64 = base64(msg);

    // Route 1: directly exercise NTLMCredentials::parseChallengeMessage and,
    // if it survives, drive createNTLMv2Hash / createNTLMv2Response (H4 sites)
    // which the HTTP-focused fix may not have hardened.
    {
      std::vector<unsigned char> decoded = Net::NTLMCredentials::fromBase64(b64);
      if (!decoded.empty()) {
        Net::NTLMCredentials::ChallengeMessage challengeMsg;
        if (Net::NTLMCredentials::parseChallengeMessage(&decoded[0], decoded.size(), challengeMsg)) {
          // second-stage consumption of the (possibly mis-sized) target/targetInfo
          std::string username = "user";
          std::string password = "pass";
          std::vector<unsigned char> hash =
              Net::NTLMCredentials::createNTLMv2Hash(username, challengeMsg.target, password);
          std::vector<unsigned char> nonce = Net::NTLMCredentials::createNonce();
          Poco::UInt64 ts = Net::NTLMCredentials::createTimestamp();
          std::vector<unsigned char> resp =
              Net::NTLMCredentials::createNTLMv2Response(hash, challengeMsg.challenge,
                                                         nonce, challengeMsg.targetInfo, ts);
          std::vector<unsigned char> lm =
              Net::NTLMCredentials::createLMv2Response(hash, challengeMsg.challenge, nonce);
          (void)resp; (void)lm;
        }
      }
    }

    // Route 2: full public path through HTTPCredentials::authenticate using a
    // synthesized WWW-Authenticate: NTLM <base64> header, so createNTLMMessage
    // is reached by the real outer API.
    {
      std::string raw =
          "HTTP/1.1 401 Unauthorized\r\n"
          "Host: example.com\r\n"
          "WWW-Authenticate: NTLM " + b64 + "\r\n"
          "\r\n";
      MemoryInputStream stream(raw.data(), raw.size());
      Net::HTTPResponse response;
      response.read(stream);

      Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
      request.setHost("example.com");

      Net::HTTPCredentials creds("user", "pass");
      creds.authenticate(request, response);
    }
  });

  return 0;
}