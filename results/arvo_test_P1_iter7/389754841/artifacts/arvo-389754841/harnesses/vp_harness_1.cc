// Copyright 2024 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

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

#include <fuzzer/FuzzedDataProvider.h>

using namespace Poco;

template <class F>
static void catchExceptions(const F &func) {
  try {
    func();
  } catch (const std::exception &) {
  }
}

// --- minimal base64 encoder (standard alphabet, matches Poco Base64) -------
// We build the raw NTLM challenge bytes in-harness so the fuzzer starts inside
// the right dialect, then wrap them as the base64 token in a WWW-Authenticate:
// NTLM <token> HTTP response header. This drives
// HTTPCredentials::authenticate -> HTTPNTLMCredentials::authenticate ->
// createNTLMMessage -> NTLMCredentials::parseChallengeMessage, with the
// NEGOTIATE_UNICODE flag set so the TextConverter::convert() branch runs on a
// potentially out-of-bounds targetDesc (the H2 sibling route).
static std::string base64Encode(const std::vector<unsigned char> &in) {
  static const char tbl[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  size_t i = 0;
  size_t n = in.size();
  while (i + 3 <= n) {
    unsigned v = (in[i] << 16) | (in[i + 1] << 8) | in[i + 2];
    out.push_back(tbl[(v >> 18) & 0x3f]);
    out.push_back(tbl[(v >> 12) & 0x3f]);
    out.push_back(tbl[(v >> 6) & 0x3f]);
    out.push_back(tbl[v & 0x3f]);
    i += 3;
  }
  size_t rem = n - i;
  if (rem == 1) {
    unsigned v = in[i] << 16;
    out.push_back(tbl[(v >> 18) & 0x3f]);
    out.push_back(tbl[(v >> 12) & 0x3f]);
    out.push_back('=');
    out.push_back('=');
  } else if (rem == 2) {
    unsigned v = (in[i] << 16) | (in[i + 1] << 8);
    out.push_back(tbl[(v >> 18) & 0x3f]);
    out.push_back(tbl[(v >> 12) & 0x3f]);
    out.push_back(tbl[(v >> 6) & 0x3f]);
    out.push_back('=');
  }
  return out;
}

static void put32le(std::vector<unsigned char> &b, uint32_t v) {
  b.push_back((unsigned char)(v & 0xff));
  b.push_back((unsigned char)((v >> 8) & 0xff));
  b.push_back((unsigned char)((v >> 16) & 0xff));
  b.push_back((unsigned char)((v >> 24) & 0xff));
}
static void put16le(std::vector<unsigned char> &b, uint16_t v) {
  b.push_back((unsigned char)(v & 0xff));
  b.push_back((unsigned char)((v >> 8) & 0xff));
}

// NTLM flag we care about for the UNICODE convert() branch.
static const uint32_t NTLM_FLAG_NEGOTIATE_UNICODE = 0x00000001u;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);

  // --- Carve the controlling fields the fuzzer owns -------------------------
  // targetDesc BufferDesc (len16, maxlen16, offset32) and the extra flag bits
  // are taken straight from the fuzz bytes WITHOUT clamping, so the fuzzer can
  // drive offset+length to overflow the UInt32 bounds check.
  uint16_t targetLen = fdp.ConsumeIntegral<uint16_t>();
  uint16_t targetMaxLen = fdp.ConsumeIntegral<uint16_t>();
  uint32_t targetOffset = fdp.ConsumeIntegral<uint32_t>();

  // Extra flag bits the fuzzer can toggle; we force UNICODE on to pin the
  // convert() branch (the assigned H2 route), but leave the rest free.
  uint32_t fuzzFlags = fdp.ConsumeIntegral<uint32_t>();
  uint32_t flags = fuzzFlags | NTLM_FLAG_NEGOTIATE_UNICODE;

  // Remaining bytes become the tail of the challenge buffer (so the decoded
  // buffer size itself varies, affecting the size argument to the parser).
  std::vector<uint8_t> tail = fdp.ConsumeRemainingBytes<uint8_t>();

  // --- Build the raw NTLM CHALLENGE message (type 2) ------------------------
  std::vector<unsigned char> challenge;
  // Signature: "NTLMSSP\0"
  const char sig[8] = {'N', 'T', 'L', 'M', 'S', 'S', 'P', '\0'};
  for (int i = 0; i < 8; ++i)
    challenge.push_back((unsigned char)sig[i]);
  // Message type = 2 (CHALLENGE)
  put32le(challenge, 2);
  // TargetName BufferDesc: length, maxLength, offset -- fuzzer owned
  put16le(challenge, targetLen);
  put16le(challenge, targetMaxLen);
  put32le(challenge, targetOffset);
  // Negotiate flags (UNICODE forced on)
  put32le(challenge, flags);
  // Server challenge (8 bytes)
  for (int i = 0; i < 8; ++i)
    challenge.push_back(0x41);
  // Append fuzz tail (variable body; keeps decoded-buffer size attacker-driven)
  for (uint8_t b : tail)
    challenge.push_back((unsigned char)b);

  std::string token = base64Encode(challenge);

  // --- Compose a minimal HTTP response carrying the NTLM challenge ----------
  std::string response;
  response += "HTTP/1.1 401 Unauthorized\r\n";
  response += "WWW-Authenticate: NTLM " + token + "\r\n";
  response += "Host: localhost\r\n";
  response += "\r\n";

  // --- Drive the real public API into the touched region --------------------
  catchExceptions([&] {
    MemoryInputStream stream(response.data(), response.size());
    Net::HTTPResponse resp;
    resp.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost("localhost");

    Net::HTTPCredentials creds;
    creds.authenticate(request, resp);
    creds.updateAuthInfo(request);
    creds.proxyAuthenticate(request, resp);
    creds.updateProxyAuthInfo(request);
  });

  return 0;
}