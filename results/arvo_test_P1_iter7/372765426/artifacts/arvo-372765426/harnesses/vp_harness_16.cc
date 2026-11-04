#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sstream>
#include <iostream>

#include "Poco/MemoryStream.h"
#include "Poco/Net/HTTPResponse.h"
#include "Poco/Net/SMTPClientSession.h"
#include "Poco/Net/StreamSocket.h"
#include "Poco/Net/SocketStream.h"
#include "Poco/Base64Encoder.h"

using namespace Poco;

// Build a base64 NTLM type-2 challenge whose BufferDesc fields are
// carved directly from the fuzz input (same shape as the recorded PoC's
// "NTLM TlRM..." challenge, just spliced into an SMTP dialog).
static std::string buildNTLMChallengeBase64(const uint8_t *data, size_t size)
{
	// Minimal NTLMSSP type-2 message layout:
	//  [0..7]   "NTLMSSP\0"
	//  [8..11]  type = 2 (LE)
	//  [12..19] target BufferDesc: len(2) maxlen(2) offset(4)
	//  [20..23] flags (LE)
	//  [24..31] challenge (8 bytes)
	// We let the fuzzer own the target BufferDesc (len/offset) and flags,
	// which are exactly the attacker-controlled fields in the root cause.
	std::vector<unsigned char> msg;
	const unsigned char sig[8] = {'N','T','L','M','S','S','P',0};
	msg.insert(msg.end(), sig, sig + 8);

	// type = 2
	unsigned char type2[4] = {2, 0, 0, 0};
	msg.insert(msg.end(), type2, type2 + 4);

	// Carve target BufferDesc + flags from fuzz bytes (give the fuzzer
	// the full uint16/uint32 ranges -- do NOT clamp to safe values).
	uint16_t tLen = 0, tMax = 0;
	uint32_t tOff = 0, flags = 0;
	if (size >= 2)  tLen  = (uint16_t)(data[0] | (data[1] << 8));
	if (size >= 4)  tMax  = (uint16_t)(data[2] | (data[3] << 8));
	if (size >= 8)  tOff  = (uint32_t)(data[4] | (data[5] << 8) |
	                                   (data[6] << 16) | (data[7] << 24));
	if (size >= 12) flags = (uint32_t)(data[8] | (data[9] << 8) |
	                                   (data[10] << 16) | (data[11] << 24));

	// Force UNICODE path so the UTF16 decode (queryConvert) is taken.
	// 0x00000001 == NTLM_FLAG_NEGOTIATE_UNICODE in Poco.
	flags |= 0x00000001u;

	auto put16 = [&](uint16_t v){ msg.push_back(v & 0xff); msg.push_back((v >> 8) & 0xff); };
	auto put32 = [&](uint32_t v){
		msg.push_back(v & 0xff); msg.push_back((v >> 8) & 0xff);
		msg.push_back((v >> 16) & 0xff); msg.push_back((v >> 24) & 0xff);
	};

	put16(tLen);   // target length
	put16(tMax);   // target max length
	put32(tOff);   // target offset  <-- unchecked by parseChallengeMessage
	put32(flags);  // flags

	// 8-byte challenge
	for (int i = 0; i < 8; ++i)
	{
		unsigned char b = (12 + (size_t)i) < size ? data[12 + i] : 0;
		msg.push_back(b);
	}

	// Append any remaining fuzz bytes as the "target info" / payload region
	// so the fuzzer can place real bytes at various offsets.
	for (size_t i = 20; i < size; ++i)
		msg.push_back(data[i]);

	std::ostringstream b64;
	Base64Encoder enc(b64);
	enc.write(reinterpret_cast<const char*>(msg.data()), (std::streamsize)msg.size());
	enc.close();
	std::string s = b64.str();
	// strip newlines the encoder may insert
	std::string out;
	for (char c : s) if (c != '\r' && c != '\n') out.push_back(c);
	return out;
}

// Build a full SMTP server-side transcript that walks SMTPClientSession
// through the NTLM AUTH exchange, delivering the crafted challenge.
static std::string buildSMTPDialog(const std::string& challengeB64)
{
	std::ostringstream s;
	// Greeting consumed on construction.
	s << "220 mock ESMTP ready\r\n";
	// Response to EHLO: advertise AUTH NTLM.
	s << "250-mock.example.com\r\n";
	s << "250-AUTH NTLM LOGIN PLAIN\r\n";
	s << "250 HELP\r\n";
	// Response to "AUTH NTLM" (initial negotiate): 334 + base64 challenge.
	s << "334 " << challengeB64 << "\r\n";
	// Response to the client's authenticate payload.
	s << "235 2.7.0 Authentication successful\r\n";
	// Trailing lines in case the client speaks more.
	s << "250 OK\r\n";
	s << "221 Bye\r\n";
	return s.str();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 1) return 0;

	// --- Route A: the SMTP NTLM login path (H2, new route) ---------------
	// Drive the crafted challenge through SMTPClientSession::loginUsingNTLM,
	// which is the SMTP-side caller of the same unchecked parseChallengeMessage.
	try
	{
		std::string challenge = buildNTLMChallengeBase64(data, size);
		std::string dialog = buildSMTPDialog(challenge);

		// SMTPClientSession reads its greeting from the stream on construction.
		// Feed the server transcript via a MemoryInputStream-backed std::istream.
		std::istringstream serverIn(dialog);
		std::ostringstream clientOut;

		// SMTPClientSession has a constructor taking (istream&, ostream&).
		Poco::Net::SMTPClientSession session(serverIn, clientOut);

		try { session.login("mock.example.com"); } catch (...) {}

		// This drives: AUTH NTLM -> read 334 challenge -> fromBase64 ->
		// parseChallengeMessage -> TextConverter/queryConvert (UTF16).
		session.loginUsingNTLM("DOMAIN\\user", "password");

		try { session.close(); } catch (...) {}
	}
	catch (const std::exception &) {}
	catch (...) {}

	return 0;
}