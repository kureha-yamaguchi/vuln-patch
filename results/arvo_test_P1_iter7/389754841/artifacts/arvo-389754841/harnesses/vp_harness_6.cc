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

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sstream>
#include <vector>

using namespace Poco;

template <class F>
static void catchExceptions(const F &func) {
  try {
    func();
  } catch (const std::exception &) {
  }
}

// Base64-encode a byte buffer the way the library would receive it in a header.
static std::string b64encode(const std::vector<unsigned char> &buf) {
  std::ostringstream oss;
  Base64Encoder enc(oss);
  if (!buf.empty())
    enc.write(reinterpret_cast<const char *>(&buf[0]),
              static_cast<std::streamsize>(buf.size()));
  enc.close();
  std::string s = oss.str();
  // Strip embedded newlines the Base64Encoder may insert.
  std::string out;
  out.reserve(s.size());
  for (char c : s)
    if (c != '\n' && c != '\r')
      out.push_back(c);
  return out;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  NullOutputStream null;

  // Carve: use the first byte to pick a "truncation/padding mode", and the rest
  // as the raw NTLM challenge bytes that we will base64-encode (the fuzzer thus
  // owns both the decoded content AND, via the mode, how the base64 string is
  // mangled before fromBase64() sees it).
  if (size < 1)
    return 0;

  const uint8_t mode = data[0];
  const uint8_t *payload = data + 1;
  size_t payloadLen = size - 1;

  // Build a minimal NTLM challenge container around the fuzzed bytes so that
  // fromBase64() yields something that may *just* pass signature/type checks
  // while the overall decoded length is near the minimum. The fuzzer still owns
  // the BufferDesc / flag fields that drive the OOB math.
  std::vector<unsigned char> decoded;
  {
    static const unsigned char kSig[8] = {'N','T','L','M','S','S','P',0};
    decoded.insert(decoded.end(), kSig, kSig + 8);
    // NTLM_MESSAGE_TYPE_CHALLENGE == 2, little-endian UInt32.
    const unsigned char kType[4] = {2, 0, 0, 0};
    decoded.insert(decoded.end(), kType, kType + 4);
    // Append fuzzed bytes as the remaining BufferDesc / flags / challenge area.
    decoded.insert(decoded.end(), payload, payload + payloadLen);
  }

  // Encode to base64, then mangle per mode to exercise fromBase64's handling of
  // truncated / over-padded / short inputs (decode-length assumption, H7).
  std::string b64 = b64encode(decoded);
  switch (mode & 0x07) {
    case 1:
      if (!b64.empty()) b64.resize(b64.size() - 1); // drop one char: misaligned
      break;
    case 2:
      if (b64.size() > 2) b64.resize(b64.size() - 2);
      break;
    case 3:
      b64.push_back('=');                           // extra padding
      break;
    case 4:
      b64 += "==";
      break;
    case 5:
      if (b64.size() > 4) b64 = b64.substr(0, 4);   // very short -> tiny decode
      break;
    case 6:
      b64.clear();                                  // empty -> empty decode path
      break;
    default:
      break;                                        // 0,7: leave intact
  }

  // ---- NEW ROUTE 1: drive fromBase64() directly and probe the decode-length
  // assumption + a round-trip oracle on well-formed data. ----
  catchExceptions([&] {
    std::vector<unsigned char> buf = Net::NTLMCredentials::fromBase64(b64);

    // Feed the possibly-short decoded buffer straight into parseChallengeMessage
    // exactly as createNTLMMessage does: &buf[0], buf.size(). This exercises the
    // overflow-prone offset/length bound checks against a buffer whose length is
    // whatever fromBase64 decided -- the heart of H7.
    if (!buf.empty()) {
      Net::NTLMCredentials::ChallengeMessage challenge;
      Net::NTLMCredentials::parseChallengeMessage(&buf[0], buf.size(), challenge);
    }

    // Oracle: toBase64 of what fromBase64 produced must itself round-trip to the
    // same bytes. If decode/encode disagree on length, the decode-length
    // assumption that createNTLMMessage relies on is already broken.
    std::string reenc = Net::NTLMCredentials::toBase64(buf);
    std::vector<unsigned char> buf2 = Net::NTLMCredentials::fromBase64(reenc);
    if (buf2.size() != buf.size() ||
        (!buf.empty() && std::memcmp(&buf[0], &buf2[0], buf.size()) != 0)) {
      fprintf(stderr,
              "[oracle:fromBase64-roundtrip] decode/encode length mismatch: "
              "%zu vs %zu\n",
              buf.size(), buf2.size());
      std::abort();
    }
  });

  // ---- NEW ROUTE 2: full public HTTP authenticate path with the crafted
  // WWW-Authenticate: NTLM <base64> header, matching the PoC's bytes-to-API
  // mapping (scheme + base64 token forwarded via substr(5)). ----
  catchExceptions([&] {
    std::string raw;
    raw += "HTTP/1.1 401 Unauthorized\r\n";
    raw += "WWW-Authenticate: NTLM " + b64 + "\r\n";
    raw += "Host: example.com\r\n";
    raw += "\r\n";

    MemoryInputStream stream(raw.data(), raw.size());
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost("example.com");

    Net::HTTPCredentials creds;
    creds.setUsername("user");
    creds.setPassword("pass");
    creds.authenticate(request, response);
    creds.updateAuthInfo(request);
  });

  // ---- Keep the generic response-parsing path too, so raw fuzzed bytes that
  // don't fit our container can still mutate toward the header form. ----
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    catchExceptions([&] { request.setHost(response.get(Net::HTTPRequest::HOST)); });

    Net::HTTPCredentials creds;
    creds.authenticate(request, response);
  });

  return 0;
}