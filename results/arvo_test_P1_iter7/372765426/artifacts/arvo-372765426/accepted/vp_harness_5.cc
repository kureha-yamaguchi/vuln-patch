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
#include "Poco/Net/NTLMCredentials.h"

using namespace Poco;

// Build a minimal NTLM CHALLENGE message where the Target (and TargetInfo)
// BufferDesc offset/length fields are carved straight from the fuzz input,
// so they can point past the end of the heap-allocated challenge buffer.
// This drives TextConverter(UTF16->UTF8)::convert -> UTF16Encoding::queryConvert
// with a source length larger than the real buffer (H5).

static void le16(std::vector<unsigned char>& v, uint16_t x) {
  v.push_back((unsigned char)(x & 0xff));
  v.push_back((unsigned char)((x >> 8) & 0xff));
}
static void le32(std::vector<unsigned char>& v, uint32_t x) {
  v.push_back((unsigned char)(x & 0xff));
  v.push_back((unsigned char)((x >> 8) & 0xff));
  v.push_back((unsigned char)((x >> 16) & 0xff));
  v.push_back((unsigned char)((x >> 24) & 0xff));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need enough bytes to carve the controlling fields.
  // Layout of carved controls (from the head of the fuzz input):
  //   [0..1]  target.length   (LE16)
  //   [2..5]  target.offset   (LE32)
  //   [6]     flags selector byte (chooses UNICODE / TARGET bits)
  //   [7..8]  targetInfo.length (LE16)
  //   [9..12] targetInfo.offset (LE32)
  //   [13..]  trailing payload bytes appended to the challenge body
  if (size < 16) return 0;

  const uint16_t targetLen  = (uint16_t)(data[0] | (data[1] << 8));
  const uint32_t targetOff  = (uint32_t)(data[2] | (data[3] << 8) |
                                         (data[4] << 16) | (data[5] << 24));
  const uint8_t  selector   = data[6];
  const uint16_t tiLen      = (uint16_t)(data[7] | (data[8] << 8));
  const uint32_t tiOff      = (uint32_t)(data[9] | (data[10] << 8) |
                                         (data[11] << 16) | (data[12] << 24));

  // NTLM flags. Low bit of selector drives NEGOTIATE_UNICODE (UTF-16 path),
  // next bit drives NEGOTIATE_TARGET (so targetInfo descriptor is parsed).
  // Give the fuzzer the whole range by OR-ing extra selector bits into flags.
  uint32_t flags = 0;
  flags |= 0x00000001u; // NTLM_FLAG_NEGOTIATE_UNICODE (bit 0)
  if (selector & 0x02) flags |= 0x00010000u; // NTLM_FLAG_NEGOTIATE_TARGET
  if (selector & 0x04) flags |= 0x00080000u; // NTLM2 key-ish bit
  // Fold remaining selector bits across the flag word so mutation reaches
  // other decode branches without clamping.
  flags |= ((uint32_t)selector) << 24;

  // Assemble the challenge message body. We deliberately DO NOT append the
  // target/targetInfo payload at the declared offset/length so that the
  // offset/length can point out of bounds relative to the real buffer.
  std::vector<unsigned char> msg;
  // Signature "NTLMSSP\0" (8 bytes).
  const char sig[8] = { 'N','T','L','M','S','S','P','\0' };
  for (int i = 0; i < 8; ++i) msg.push_back((unsigned char)sig[i]);
  // Message type = 2 (CHALLENGE), LE32.
  le32(msg, 2);
  // Target BufferDesc: length(LE16), maxLen/reserved(LE16), offset(LE32).
  le16(msg, targetLen);
  le16(msg, 0); // reserved (drives the strlen-trim branch when 0)
  le32(msg, targetOff);
  // flags (LE32).
  le32(msg, flags);
  // server challenge (8 bytes).
  for (int i = 0; i < 8; ++i)
    msg.push_back((unsigned char)(data[(13 + i) % size]));

  if (flags & 0x00010000u) {
    // reserved 8 bytes present when NEGOTIATE_TARGET.
    for (int i = 0; i < 8; ++i) msg.push_back(0);
    // TargetInfo BufferDesc.
    le16(msg, tiLen);
    le16(msg, 0);
    le32(msg, tiOff);
  }

  // Splice remaining fuzz bytes in as trailing body content so some
  // offset/length combinations do land inside the buffer too, giving the
  // fuzzer a continuum between in-bounds and out-of-bounds reads.
  for (size_t i = 13; i < size; ++i) msg.push_back(data[i]);

  // Route A: direct through the base64 round-trip + parseChallengeMessage.
  // This exercises toBase64 / fromBase64 (not yet in the covered set) and
  // then the unchecked offset/length arithmetic that reaches queryConvert.
  try {
    std::string b64 = Net::NTLMCredentials::toBase64(msg);
    std::vector<unsigned char> decoded = Net::NTLMCredentials::fromBase64(b64);
    if (!decoded.empty()) {
      Net::NTLMCredentials::ChallengeMessage challengeMsg;
      bool ok = Net::NTLMCredentials::parseChallengeMessage(
          &decoded[0], decoded.size(), challengeMsg);

      if (ok) {
        // Drive the parsed state further through the other, not-yet-covered
        // route-in helpers that re-consume the (possibly mis-sized) target /
        // targetInfo through TextConverter again.
        try {
          std::vector<unsigned char> hash =
              Net::NTLMCredentials::createNTLMv2Hash(
                  "user", challengeMsg.target, "pass");
          Net::NTLMCredentials::NegotiateMessage neg;
          neg.domain = challengeMsg.target;
          std::vector<unsigned char> negBuf =
              Net::NTLMCredentials::formatNegotiateMessage(neg);
          (void)hash;
          (void)negBuf;
        } catch (const std::exception&) {
        }
      }
    }
  } catch (const std::exception&) {
  }

  // Route B: parse directly against the raw (un-base64'd) buffer as well, so
  // the fuzzer reaches queryConvert even when base64 encode/decode perturbs
  // the body. Same unchecked offset/length path, distinct backing buffer.
  try {
    Net::NTLMCredentials::ChallengeMessage challengeMsg2;
    Net::NTLMCredentials::parseChallengeMessage(
        &msg[0], msg.size(), challengeMsg2);
  } catch (const std::exception&) {
  }

  return 0;
}