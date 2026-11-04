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
#include <vector>
#include <string>

using namespace Poco;

// NTLM flags (mirror NTLMCredentials constants; used only to build the input buffer)
static const Poco::UInt32 FLAG_UNICODE   = 0x00000001u; // NTLM_FLAG_NEGOTIATE_UNICODE
static const Poco::UInt32 FLAG_TARGET    = 0x00000004u; // NTLM_FLAG_NEGOTIATE_TARGET
static const Poco::UInt32 FLAG_NTLM2_KEY = 0x00080000u; // NTLM_FLAG_NEGOTIATE_NTLM2_KEY

static void putLE16(std::vector<unsigned char>& b, Poco::UInt16 v)
{
	b.push_back((unsigned char)(v & 0xff));
	b.push_back((unsigned char)((v >> 8) & 0xff));
}
static void putLE32(std::vector<unsigned char>& b, Poco::UInt32 v)
{
	b.push_back((unsigned char)(v & 0xff));
	b.push_back((unsigned char)((v >> 8) & 0xff));
	b.push_back((unsigned char)((v >> 16) & 0xff));
	b.push_back((unsigned char)((v >> 24) & 0xff));
}

static Poco::UInt16 rd16(const uint8_t* p)
{
	return (Poco::UInt16)(p[0] | (p[1] << 8));
}
static Poco::UInt32 rd32(const uint8_t* p)
{
	return (Poco::UInt32)(p[0] | (p[1] << 8) | (p[2] << 16) | ((Poco::UInt32)p[3] << 24));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	// Header layout we carve from the fuzz input:
	//   [0..1]  targetDesc.length
	//   [2..3]  targetDesc.offset
	//   [4..7]  targetDesc.reserved (maxlen; actually part of BufferDesc -> reserved)
	//   [8..9]  targetInfoDesc.length
	//   [10..11] targetInfoDesc.offset
	//   [12..15] message.flags (OR'd with path-selecting flags)
	//   [16..]   payload bytes spliced as the challenge target/targetInfo region
	if (size < 16)
		return 0;

	Poco::UInt16 tgtLen = rd16(data + 0);
	Poco::UInt16 tgtOff = rd16(data + 2);
	Poco::UInt32 tgtRes = rd32(data + 4);
	Poco::UInt16 tiLen  = rd16(data + 8);
	Poco::UInt16 tiOff  = rd16(data + 10);
	Poco::UInt32 fuzzFlags = rd32(data + 12);

	const uint8_t* payload = data + 16;
	size_t payloadLen = size - 16;

	// Build an NTLMSSP type-2 (CHALLENGE) message buffer.
	//
	// Layout:
	//   "NTLMSSP\0"              (8 bytes)
	//   type = 2                 (4 bytes)
	//   target BufferDesc        (length16, maxlen16, offset32)  -- but POCO readBufferDesc
	//                            reads length16, reserved16, offset32
	//   flags                    (4 bytes)
	//   challenge                (8 bytes)
	//   reserved                 (8 bytes)  [present when NEGOTIATE_TARGET]
	//   targetInfo BufferDesc    (8 bytes)  [present when NEGOTIATE_TARGET]
	//   ... payload / target data ...
	std::vector<unsigned char> buf;

	buf.push_back('N'); buf.push_back('T'); buf.push_back('L'); buf.push_back('M');
	buf.push_back('S'); buf.push_back('S'); buf.push_back('P'); buf.push_back(0x00);

	putLE32(buf, 2); // NTLM_MESSAGE_TYPE_CHALLENGE

	// target BufferDesc: length(16), reserved(16), offset(32)
	putLE16(buf, tgtLen);
	putLE16(buf, (Poco::UInt16)(tgtRes & 0xffff));
	putLE32(buf, (Poco::UInt32)tgtOff);

	// flags: always force the UNICODE + NTLM2_KEY + TARGET bits so the UTF-16
	// target decode path AND the targetInfo path AND the v2 response path run.
	Poco::UInt32 flags = fuzzFlags | FLAG_UNICODE | FLAG_TARGET | FLAG_NTLM2_KEY;
	putLE32(buf, flags);

	// 8-byte challenge
	for (int i = 0; i < 8; ++i)
		buf.push_back(payloadLen ? payload[i % payloadLen] : (unsigned char)i);

	// reserved (8 bytes) because NEGOTIATE_TARGET set
	for (int i = 0; i < 8; ++i)
		buf.push_back(0x00);

	// targetInfo BufferDesc: length(16), reserved(16), offset(32)
	putLE16(buf, tiLen);
	putLE16(buf, 0x0000);
	putLE32(buf, (Poco::UInt32)tiOff);

	// Append the fuzz payload as the trailing data region. Offsets/lengths above
	// are fuzz-controlled and intentionally NOT clamped to this region, so they
	// may point past the buffer end -- that is the OOB we are hunting.
	buf.insert(buf.end(), payload, payload + payloadLen);

	if (buf.empty())
		return 0;

	// ---- Route A: direct second-stage path (H4). ----
	// Parse the challenge we built, then drive challengeMsg.target / targetInfo
	// through createNTLMv2Hash / createNTLMv2Response / createLMv2Response /
	// formatAuthenticateMessage -- the second convert/consume sites that the
	// HTTP-focused fix may not have hardened.
	try {
		Net::NTLMCredentials::ChallengeMessage challengeMsg;
		if (Net::NTLMCredentials::parseChallengeMessage(&buf[0], buf.size(), challengeMsg))
		{
			std::string username = "user";
			std::string password = "pass";

			// Hash depends on challengeMsg.target (second TextConverter consumer).
			std::vector<unsigned char> ntlm2Hash =
				Net::NTLMCredentials::createNTLMv2Hash(username, challengeMsg.target, password);

			std::vector<unsigned char> lmNonce  = Net::NTLMCredentials::createNonce();
			std::vector<unsigned char> ntlmNonce = Net::NTLMCredentials::createNonce();
			Poco::UInt64 timestamp = Net::NTLMCredentials::createTimestamp();

			std::vector<unsigned char> lmResp =
				Net::NTLMCredentials::createLMv2Response(ntlm2Hash, challengeMsg.challenge, lmNonce);

			// Consumes challengeMsg.targetInfo (possibly mis-sized via unchecked desc).
			std::vector<unsigned char> ntlmResp =
				Net::NTLMCredentials::createNTLMv2Response(ntlm2Hash, challengeMsg.challenge,
					ntlmNonce, challengeMsg.targetInfo, timestamp);

			Net::NTLMCredentials::AuthenticateMessage authMsg;
			authMsg.flags        = challengeMsg.flags;
			authMsg.target       = challengeMsg.target;
			authMsg.username     = username;
			authMsg.lmResponse   = lmResp;
			authMsg.ntlmResponse = ntlmResp;

			std::vector<unsigned char> out =
				Net::NTLMCredentials::formatAuthenticateMessage(authMsg);

			// Round-trip the formatted message through base64 (another public API).
			std::string b64 = Net::NTLMCredentials::toBase64(out);
			std::vector<unsigned char> back = Net::NTLMCredentials::fromBase64(b64);
			(void)back;
		}
	} catch (const std::exception&) {
	}

	// ---- Route B: full public HTTP entry point (anchors the PoC mapping). ----
	// Base64 the challenge buffer and hand it to HTTPCredentials::authenticate via
	// a synthesised WWW-Authenticate: NTLM header -- the exact route the PoC takes.
	try {
		std::string b64 = Net::NTLMCredentials::toBase64(buf);

		std::string responseText =
			"HTTP/1.1 401 Unauthorized\r\n"
			"Host: example.com\r\n"
			"WWW-Authenticate: NTLM " + b64 + "\r\n"
			"\r\n";

		MemoryInputStream stream(responseText.data(), responseText.size());
		Net::HTTPResponse response;
		response.read(stream);

		Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
		request.setHost("example.com");

		Net::HTTPCredentials creds;
		creds.authenticate(request, response);
	} catch (const std::exception&) {
	}

	return 0;
}