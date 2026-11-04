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
#include "Poco/Base64Encoder.h"
#include "Poco/Base64Decoder.h"

using namespace Poco;

namespace {

template <class F>
void catchExceptions(const F &func) {
  try {
    func();
  } catch (const std::exception &) {
  }
}

// Build a base64 string from raw bytes using the real Poco Base64 encoder.
std::string base64Encode(const std::vector<unsigned char>& raw) {
  std::string out;
  Poco::MemoryOutputStream mos(nullptr, 0); // placeholder, not used
  // Use a std::string-backed stream via ostringstream-free approach:
  // Poco::Base64Encoder writes to an std::ostream. We route through a
  // string stream built from Poco facilities.
  std::string result;
  {
    // Reserve a generous buffer and encode into it.
    std::vector<char> buf(raw.size() * 2 + 16);
    Poco::MemoryOutputStream mstream(&buf[0], buf.size());
    Poco::Base64Encoder enc(mstream);
    enc.write(reinterpret_cast<const char*>(raw.data()), (std::streamsize)raw.size());
    enc.close();
    std::streamsize n = mstream.charsWritten();
    if (n < 0) n = 0;
    if ((std::size_t)n > buf.size()) n = (std::streamsize)buf.size();
    result.assign(&buf[0], (std::size_t)n);
  }
  return result;
}

// Little-endian stores
void put16(std::vector<unsigned char>& v, Poco::UInt16 x) {
  v.push_back((unsigned char)(x & 0xff));
  v.push_back((unsigned char)((x >> 8) & 0xff));
}
void put32(std::vector<unsigned char>& v, Poco::UInt32 x) {
  v.push_back((unsigned char)(x & 0xff));
  v.push_back((unsigned char)((x >> 8) & 0xff));
  v.push_back((unsigned char)((x >> 16) & 0xff));
  v.push_back((unsigned char)((x >> 24) & 0xff));
}

} // namespace

// NTLM flags (values from Poco NTLMCredentials)
static const Poco::UInt32 NTLM_FLAG_NEGOTIATE_UNICODE = 0x00000001;
static const Poco::UInt32 NTLM_FLAG_NEGOTIATE_TARGET  = 0x00000004;
static const Poco::UInt32 NTLM_FLAG_NEGOTIATE_NTLM2_KEY = 0x00080000;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  NullOutputStream null;

  // ---- Route A: anchor path, drive the raw bytes as an HTTP response
  // through HTTPCredentials::authenticate exactly like the reference
  // harness (keeps the recorded PoC valid as a seed).
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Net::HTTPRequest::HOST));

    Net::HTTPCredentials creds;
    creds.authenticate(request, response);
  });

  // ---- Route B (NEW): construct an NTLM type-2 challenge buffer here,
  // carving the controlling BufferDesc offset/length fields straight from
  // the fuzz bytes, then feed it as a *Proxy-Authenticate: NTLM <base64>*
  // header and drive it through HTTPCredentials::proxyAuthenticate /
  // updateProxyAuthInfo -- a different public entry path into the same
  // parseChallengeMessage() -> TextConverter -> UTF16Encoding::queryConvert
  // site than the reference harness exercised.
  catchExceptions([&] {
    if (size < 12) return;

    // Carve the attacker-controlled descriptor fields from the input.
    // These intentionally are NOT clamped: the whole uint16/uint32 range
    // is handed to the fuzzer so it can violate offset+length<=size.
    Poco::UInt16 targetLen   = (Poco::UInt16)(data[0] | (data[1] << 8));
    Poco::UInt16 targetOff   = (Poco::UInt16)(data[2] | (data[3] << 8));
    Poco::UInt16 tiLen       = (Poco::UInt16)(data[4] | (data[5] << 8));
    Poco::UInt16 tiOff       = (Poco::UInt16)(data[6] | (data[7] << 8));
    Poco::UInt32 flags = (Poco::UInt32)data[8]
                       | ((Poco::UInt32)data[9] << 8)
                       | ((Poco::UInt32)data[10] << 16)
                       | ((Poco::UInt32)data[11] << 24);

    // Force the UTF-16 decode branch + target-info branch + ntlm2 so that
    // createNTLMMessage proceeds past parseChallengeMessage into the
    // response-generation converts too.
    flags |= NTLM_FLAG_NEGOTIATE_UNICODE;
    if (size & 1) flags |= NTLM_FLAG_NEGOTIATE_TARGET;
    if (size & 2) flags |= NTLM_FLAG_NEGOTIATE_NTLM2_KEY;

    const uint8_t* payload = data + 12;
    size_t payloadLen = size - 12;

    std::vector<unsigned char> msg;
    // signature "NTLMSSP\0"
    const char sig[8] = {'N','T','L','M','S','S','P','\0'};
    msg.insert(msg.end(), sig, sig + 8);
    // message type = 2 (challenge)
    put32(msg, 2);

    // target BufferDesc: len, maxlen, offset
    put16(msg, targetLen);
    put16(msg, targetLen);
    put32(msg, targetOff);

    // flags
    put32(msg, flags);

    // challenge (8 bytes)
    for (int i = 0; i < 8; ++i)
      msg.push_back(payloadLen > (size_t)i ? payload[i] : (unsigned char)0);

    if (flags & NTLM_FLAG_NEGOTIATE_TARGET) {
      // reserved (8 bytes)
      for (int i = 0; i < 8; ++i) msg.push_back(0);
      // targetInfo BufferDesc
      put16(msg, tiLen);
      put16(msg, tiLen);
      put32(msg, tiOff);
    }

    // Append the rest of the payload as the raw body region that the
    // descriptors may (or may not) legitimately point into.
    for (size_t i = 8; i < payloadLen; ++i)
      msg.push_back(payload[i]);

    std::string b64 = base64Encode(msg);
    if (b64.empty()) return;

    // Build an HTTP response carrying this as a Proxy-Authenticate NTLM
    // challenge and drive the proxy auth path.
    std::string raw =
        "HTTP/1.1 407 Proxy Authentication Required\r\n"
        "Host: localhost\r\n"
        "Proxy-Authenticate: NTLM " + b64 + "\r\n"
        "\r\n";

    MemoryInputStream stream(raw.data(), raw.size());
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost("localhost");

    Net::HTTPCredentials creds("user", "pass");
    creds.proxyAuthenticate(request, response);
    creds.updateProxyAuthInfo(request);
  });

  // ---- Route C (NEW): same crafted challenge, but delivered via
  // WWW-Authenticate so the ordinary authenticate()/updateAuthInfo() path
  // runs against our carved descriptors (distinct from Route A, which uses
  // the fuzzer's raw bytes verbatim).
  catchExceptions([&] {
    if (size < 12) return;

    Poco::UInt16 targetLen = (Poco::UInt16)(data[0] | (data[1] << 8));
    Poco::UInt16 targetOff = (Poco::UInt16)(data[2] | (data[3] << 8));
    Poco::UInt32 flags = NTLM_FLAG_NEGOTIATE_UNICODE | NTLM_FLAG_NEGOTIATE_NTLM2_KEY;

    const uint8_t* payload = data + 12;
    size_t payloadLen = size - 12;

    std::vector<unsigned char> msg;
    const char sig[8] = {'N','T','L','M','S','S','P','\0'};
    msg.insert(msg.end(), sig, sig + 8);
    put32(msg, 2);
    put16(msg, targetLen);
    put16(msg, targetLen);
    put32(msg, targetOff);
    put32(msg, flags);
    for (int i = 0; i < 8; ++i)
      msg.push_back(payloadLen > (size_t)i ? payload[i] : (unsigned char)0);
    for (size_t i = 8; i < payloadLen; ++i)
      msg.push_back(payload[i]);

    std::string b64 = base64Encode(msg);
    if (b64.empty()) return;

    // Metamorphic oracle: base64 round-trip of the challenge value must be
    // lossless (any correct base64 impl). Decode what we encoded and
    // compare against the original raw message bytes.
    {
      std::vector<char> dec(msg.size() + 16);
      Poco::MemoryInputStream bin(b64.data(), b64.size());
      Poco::Base64Decoder dech(bin);
      dech.read(&dec[0], (std::streamsize)dec.size());
      std::streamsize got = dech.gcount();
      if (got >= 0 && (std::size_t)got == msg.size()) {
        if (std::memcmp(&dec[0], msg.data(), msg.size()) != 0) {
          fprintf(stderr, "[oracle:base64-roundtrip] decoded bytes differ from encoded input\n");
          std::abort();
        }
      }
    }

    std::string raw =
        "HTTP/1.1 401 Unauthorized\r\n"
        "Host: localhost\r\n"
        "WWW-Authenticate: NTLM " + b64 + "\r\n"
        "\r\n";

    MemoryInputStream stream(raw.data(), raw.size());
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost("localhost");

    Net::HTTPCredentials creds("user", "pass");
    creds.authenticate(request, response);
    creds.updateAuthInfo(request);
  });

  return 0;
}