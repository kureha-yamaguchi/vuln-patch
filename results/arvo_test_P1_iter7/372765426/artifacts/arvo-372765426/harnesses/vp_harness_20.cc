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

static inline void put32(std::vector<unsigned char>& v, Poco::UInt32 x)
{
	v.push_back((unsigned char)(x & 0xff));
	v.push_back((unsigned char)((x >> 8) & 0xff));
	v.push_back((unsigned char)((x >> 16) & 0xff));
	v.push_back((unsigned char)((x >> 24) & 0xff));
}

static inline void put16(std::vector<unsigned char>& v, Poco::UInt16 x)
{
	v.push_back((unsigned char)(x & 0xff));
	v.push_back((unsigned char)((x >> 8) & 0xff));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	// ---- Route 1: anchor on the known public path, so the recorded PoC still
	// reaches HTTPCredentials::authenticate -> createNTLMMessage -> parseChallengeMessage.
	try {
		MemoryInputStream stream(reinterpret_cast<const char *>(data), size);
		Net::HTTPResponse response;
		response.read(stream);

		Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
		request.setHost(response.get(Net::HTTPRequest::HOST, ""));

		Net::HTTPCredentials creds;
		creds.authenticate(request, response);
	} catch (const std::exception &) {
	} catch (...) {
	}

	// ---- Route 2 (NEW): build an NTLMSSP type-2 challenge buffer in-harness
	// with adversarial target/targetInfo descriptors carved from fuzz bytes,
	// drive parseChallengeMessage directly, then feed the parsed state into
	// createNTLMv2Hash / createLMv2Response / createNTLMv2Response and
	// formatAuthenticateMessage -- exercising the second-stage response path and
	// formatAuthenticateMessage, which the existing set does not call directly.
	//
	// Layout of the message we construct (little endian):
	//   [0..6]   "NTLMSSP"
	//   [7]      0x00
	//   [8..11]  type = 2
	//   [12..19] targetDesc: len(u16), maxlen(u16), offset(u32)
	//   [20..23] flags
	//   [24..31] challenge (8 bytes)
	//   [32..39] reserved (present when NEGOTIATE_TARGET set)
	//   [40..47] targetInfoDesc: len(u16), maxlen(u16), offset(u32)
	//   trailer payload bytes follow
	if (size >= 16)
	{
		// Carve the attacker-controlled descriptor + flag fields.
		Poco::UInt16 tgtLen    = (Poco::UInt16)(data[0] | (data[1] << 8));
		Poco::UInt32 tgtOff    = (Poco::UInt32)(data[2] | (data[3] << 8) |
		                                        (data[4] << 16) | (data[5] << 24));
		Poco::UInt16 tiLen     = (Poco::UInt16)(data[6] | (data[7] << 8));
		Poco::UInt32 tiOff     = (Poco::UInt32)(data[8] | (data[9] << 8) |
		                                        (data[10] << 16) | (data[11] << 24));

		// Flags: always force UNICODE + NTLM2_KEY so the HTTP path would proceed
		// to response generation; let byte 12 add further attacker flag bits
		// (including NEGOTIATE_TARGET so the targetInfo descriptor is parsed).
		Poco::UInt32 flags = Net::NTLMCredentials::NTLM_FLAG_NEGOTIATE_UNICODE
		                   | Net::NTLMCredentials::NTLM_FLAG_NEGOTIATE_NTLM2_KEY;
		flags |= ((Poco::UInt32)data[12]) << 24; // sprinkle attacker bits up high
		if (data[13] & 1)
			flags |= Net::NTLMCredentials::NTLM_FLAG_NEGOTIATE_TARGET;

		bool negTarget = (flags & Net::NTLMCredentials::NTLM_FLAG_NEGOTIATE_TARGET) != 0;

		// Payload = remaining fuzz bytes after the 14 header-control bytes.
		const uint8_t* payload = data + 14;
		size_t payloadLen = size - 14;

		std::vector<unsigned char> msg;
		const char sig[8] = { 'N','T','L','M','S','S','P', 0 };
		for (int i = 0; i < 8; ++i) msg.push_back((unsigned char)sig[i]);

		put32(msg, 2u); // NTLM_MESSAGE_TYPE_CHALLENGE

		// targetDesc
		put16(msg, tgtLen);
		put16(msg, tgtLen); // maxlen
		put32(msg, tgtOff);

		put32(msg, flags);

		// challenge (8 bytes)
		for (int i = 0; i < 8; ++i) msg.push_back(0x41);

		if (negTarget)
		{
			// reserved u64
			for (int i = 0; i < 8; ++i) msg.push_back(0x00);
			// targetInfoDesc
			put16(msg, tiLen);
			put16(msg, tiLen);
			put32(msg, tiOff);
		}

		// Append the attacker payload (the bytes the descriptors point into).
		msg.insert(msg.end(), payload, payload + payloadLen);

		Net::NTLMCredentials::ChallengeMessage challengeMsg;
		try {
			if (Net::NTLMCredentials::parseChallengeMessage(&msg[0], msg.size(), challengeMsg))
			{
				// Second-stage: consume target / targetInfo through the response
				// generators, exactly as createNTLMMessage does, but reached via
				// a direct route with harness-built adversarial state.
				std::string username = "user";
				std::string domain;
				Net::NTLMCredentials::splitUsername("user@dom", username, domain);

				std::vector<unsigned char> ntlm2Hash =
					Net::NTLMCredentials::createNTLMv2Hash(username, challengeMsg.target, "pw");

				std::vector<unsigned char> lmNonce = Net::NTLMCredentials::createNonce();
				std::vector<unsigned char> ntlmNonce = Net::NTLMCredentials::createNonce();
				Poco::UInt64 ts = Net::NTLMCredentials::createTimestamp();

				std::vector<unsigned char> lmResp =
					Net::NTLMCredentials::createLMv2Response(ntlm2Hash, challengeMsg.challenge, lmNonce);
				std::vector<unsigned char> ntlmResp =
					Net::NTLMCredentials::createNTLMv2Response(
						ntlm2Hash, challengeMsg.challenge, ntlmNonce,
						challengeMsg.targetInfo, ts);

				Net::NTLMCredentials::AuthenticateMessage authMsg;
				authMsg.flags = challengeMsg.flags;
				authMsg.target = challengeMsg.target;
				authMsg.username = username;
				authMsg.lmResponse = lmResp;
				authMsg.ntlmResponse = ntlmResp;

				std::vector<unsigned char> out =
					Net::NTLMCredentials::formatAuthenticateMessage(authMsg);

				// Round-trip oracle: base64 encode then decode must recover bytes.
				std::string b64 = Net::NTLMCredentials::toBase64(out);
				std::vector<unsigned char> back = Net::NTLMCredentials::fromBase64(b64);
				if (back != out)
				{
					fprintf(stderr, "[oracle:ntlm-base64-roundtrip] "
					        "toBase64/fromBase64 disagree (%zu vs %zu bytes)\n",
					        out.size(), back.size());
					std::abort();
				}
			}
		} catch (const std::exception &) {
		} catch (...) {
		}
	}

	return 0;
}