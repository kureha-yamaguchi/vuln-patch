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

#include "Poco/TextConverter.h"
#include "Poco/TextEncoding.h"
#include "Poco/UTF16Encoding.h"
#include "Poco/UTF8Encoding.h"
#include "Poco/Base64Encoder.h"

using namespace Poco;

template <class F>
static void catchExceptions(const F &func) {
  try {
    func();
  } catch (const std::exception &) {
  } catch (...) {
  }
}

// Build a base64-encoded NTLM CHALLENGE message whose BufferDesc offset/length
// fields are carved directly from the fuzz input, so the fuzzer owns the exact
// values that parseChallengeMessage trusts (the root cause).
static std::string base64Encode(const std::vector<unsigned char> &buf) {
  std::string out;
  {
    Poco::MemoryOutputStream mos(nullptr, 0); // not used; placeholder guard
  }
  std::ostringstream oss;
  Poco::Base64Encoder enc(oss);
  if (!buf.empty())
    enc.write(reinterpret_cast<const char *>(&buf[0]),
              static_cast<std::streamsize>(buf.size()));
  enc.close();
  out = oss.str();
  // strip whitespace/newlines that Base64Encoder may insert
  std::string clean;
  clean.reserve(out.size());
  for (char c : out)
    if (c != '\n' && c != '\r')
      clean.push_back(c);
  return clean;
}

static void putU16(std::vector<unsigned char> &v, std::size_t pos, uint16_t x) {
  if (pos + 2 > v.size()) v.resize(pos + 2, 0);
  v[pos] = (unsigned char)(x & 0xff);
  v[pos + 1] = (unsigned char)((x >> 8) & 0xff);
}

static void putU32(std::vector<unsigned char> &v, std::size_t pos, uint32_t x) {
  if (pos + 4 > v.size()) v.resize(pos + 4, 0);
  v[pos] = (unsigned char)(x & 0xff);
  v[pos + 1] = (unsigned char)((x >> 8) & 0xff);
  v[pos + 2] = (unsigned char)((x >> 16) & 0xff);
  v[pos + 3] = (unsigned char)((x >> 24) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  NullOutputStream null;

  // ---- Route 1 (ANCHOR): drive the raw HTTP response through HTTPCredentials,
  // exactly as the reference harness / PoC expects (bytes -> stream -> API). ----
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    if (response.has(Net::HTTPRequest::HOST))
      request.setHost(response.get(Net::HTTPRequest::HOST));

    Net::HTTPCredentials creds;
    creds.authenticate(request, response);
  });

  // ---- Route 2 (NEW): directly exercise TextConverter::convert / queryConvert
  // on a fuzzer-controlled UTF-16 LE source. This is the faulting helper's
  // parallel caller and no accepted harness calls TextConverter::convert on a
  // raw fuzzed buffer. ----
  catchExceptions([&] {
    // Treat the whole input as a UTF-16 LE byte stream.
    std::string src(reinterpret_cast<const char *>(data), size);
    Poco::UTF16Encoding utf16(Poco::UTF16Encoding::LITTLE_ENDIAN_BYTE_ORDER);
    Poco::UTF8Encoding utf8;
    Poco::TextConverter converter(utf16, utf8);
    std::string dst;
    converter.convert(src, dst);

    // Metamorphic / sanity oracle: round-trip equivalence check.
    // Re-encode the UTF-8 result back to UTF-16 LE and decode once more;
    // a second decode of an already-canonicalised UTF-8 string must be
    // idempotent (decoding valid UTF-8 twice via converter should be stable).
    Poco::TextConverter back(utf8, utf16);
    std::string reUtf16;
    back.convert(dst, reUtf16);
    Poco::TextConverter again(utf16, utf8);
    std::string dst2;
    again.convert(reUtf16, dst2);
    if (!dst.empty() && dst != dst2) {
      // Decode(Encode(Decode(x))) must equal Decode(x) for any correct
      // encoder/decoder pair operating on valid intermediate UTF-8.
      fprintf(stderr,
              "[oracle:utf16-roundtrip] UTF-16<->UTF-8 round-trip disagreed "
              "(%zu vs %zu bytes)\n",
              dst.size(), dst2.size());
      std::abort();
    }
  });

  // ---- Route 3 (NEW): construct an NTLM CHALLENGE in which the fuzzer owns the
  // target/targetInfo BufferDesc offset+length fields and the flags, then feed
  // it through the real HTTPCredentials::authenticate path via a synthesized
  // WWW-Authenticate: NTLM <base64> header. This exercises the NEGOTIATE_TARGET
  // (targetInfo) branch and the reserved-field path that the PoC does not. ----
  if (size >= 16) {
    catchExceptions([&] {
      // Carve controlling fields from the fuzz bytes.
      uint32_t flags = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
                       ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
      uint16_t targetLen = (uint16_t)data[4] | ((uint16_t)data[5] << 8);
      uint16_t targetOff = (uint16_t)data[6] | ((uint16_t)data[7] << 8);
      uint16_t tiLen = (uint16_t)data[8] | ((uint16_t)data[9] << 8);
      uint16_t tiOff = (uint16_t)data[10] | ((uint16_t)data[11] << 8);
      uint16_t tailBytes = (uint16_t)data[12] | ((uint16_t)data[13] << 8);

      // Build the raw challenge buffer.
      std::vector<unsigned char> msg;
      // "NTLMSSP\0" signature (8 bytes)
      const char sig[8] = {'N', 'T', 'L', 'M', 'S', 'S', 'P', '\0'};
      msg.insert(msg.end(), sig, sig + 8);
      // message type = 2 (CHALLENGE), 4 bytes LE
      putU32(msg, msg.size(), 2u);

      // target BufferDesc: len(2), maxlen(2), offset(4)
      std::size_t targetDescPos = msg.size();
      msg.resize(targetDescPos + 8, 0);
      putU16(msg, targetDescPos + 0, targetLen);
      putU16(msg, targetDescPos + 2, targetLen);
      putU32(msg, targetDescPos + 4, (uint32_t)targetOff);

      // flags (4 bytes LE)
      putU32(msg, msg.size(), flags);

      // challenge (8 bytes)
      std::size_t chPos = msg.size();
      msg.resize(chPos + 8, 0);
      for (int i = 0; i < 8; i++)
        msg[chPos + i] = (unsigned char)(0xA0 + i);

      // If NEGOTIATE_TARGET (0x00000004) is set, parseChallengeMessage reads an
      // 8-byte reserved field followed by the targetInfo BufferDesc.
      const uint32_t NTLM_FLAG_NEGOTIATE_TARGET = 0x00000004;
      if (flags & NTLM_FLAG_NEGOTIATE_TARGET) {
        // reserved 8 bytes
        std::size_t resPos = msg.size();
        msg.resize(resPos + 8, 0);
        // targetInfo BufferDesc
        std::size_t tiDescPos = msg.size();
        msg.resize(tiDescPos + 8, 0);
        putU16(msg, tiDescPos + 0, tiLen);
        putU16(msg, tiDescPos + 2, tiLen);
        putU32(msg, tiDescPos + 4, (uint32_t)tiOff);
      }

      // Append some fuzzer-controlled tail payload (the "data" region the
      // descriptors may point into or past).
      std::size_t payloadStart = 16;
      std::size_t avail = (size > payloadStart) ? (size - payloadStart) : 0;
      std::size_t want = tailBytes % 512;
      if (want > avail) want = avail;
      for (std::size_t i = 0; i < want; i++)
        msg.push_back(data[payloadStart + i]);

      std::string b64 = base64Encode(msg);

      // Synthesize an HTTP response carrying the NTLM challenge and drive the
      // real authenticate() path.
      std::string raw =
          "HTTP/1.1 401 Unauthorized\r\n"
          "WWW-Authenticate: NTLM " + b64 + "\r\n"
          "\r\n";
      MemoryInputStream stream(raw.data(), raw.size());
      Net::HTTPResponse response;
      response.read(stream);

      Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
      request.setHost("example.com");

      Net::HTTPCredentials creds("user", "pass");
      creds.authenticate(request, response);
    });
  }

  return 0;
}