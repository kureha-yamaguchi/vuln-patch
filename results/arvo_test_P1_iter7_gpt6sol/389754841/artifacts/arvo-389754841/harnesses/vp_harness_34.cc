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

#include <cstddef>
#include <cstdint>
#include <exception>
#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	if (size < 8 || size > 4096) return 0;

	// A Type-2 message with a valid, in-bounds UTF-16LE target. The entire
	// target-info descriptor, including its unchecked 32-bit offset, remains
	// controlled by the fuzz input.
	std::vector<unsigned char> challenge(58, 0);
	const unsigned char prefix[] = {
		'N', 'T', 'L', 'M', 'S', 'S', 'P', 0, 2, 0, 0, 0
	};
	for (size_t i = 0; i < sizeof(prefix); ++i) challenge[i] = prefix[i];

	challenge[12] = 2;   // Target length
	challenge[14] = 2;   // Target allocated length
	challenge[16] = 56;  // Target offset
	challenge[20] = 0x05; // Unicode and negotiate-target flags
	challenge[22] = 0x08; // NTLM2-key flag
	for (size_t i = 0; i < 8; ++i) challenge[24 + i] = data[(8 + i) % size];

	challenge[40] = data[0];
	challenge[41] = data[1];
	challenge[42] = data[6];
	challenge[43] = data[7];
	for (size_t i = 0; i < 4; ++i) challenge[44 + i] = data[2 + i];

	challenge[56] = static_cast<unsigned char>('A' + data[7] % 26);
	challenge[57] = 0;

	Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
	request.setHost("localhost");
	Poco::Net::HTTPNTLMCredentials ntlm;
	ntlm.setHost("localhost");
	ntlm.setUsername(std::string(1, static_cast<char>('A' + data[0] % 26)));

	// Exercise the negotiate-message route before any potentially crashing
	// challenge. This sends a real Type-1 request through the HTTP API.
	try {
		ntlm.authenticate(request, std::string());
	} catch (const std::exception&) {
	}

	// Establish the Unicode-target path with a valid target-info descriptor.
	// Keep this call separate so an authentication error cannot skip the
	// fuzz-controlled descriptor below.
	std::vector<unsigned char> validChallenge = challenge;
	validChallenge[40] = validChallenge[41] = 0;
	validChallenge[42] = validChallenge[43] = 0;
	validChallenge[44] = 56;
	validChallenge[45] = validChallenge[46] = validChallenge[47] = 0;
	try {
		ntlm.authenticate(
			request, Poco::Net::NTLMCredentials::toBase64(validChallenge));
	} catch (const std::exception&) {
	}

	try {
		ntlm.authenticate(
			request, Poco::Net::NTLMCredentials::toBase64(challenge));
	} catch (const std::exception&) {
	}

	// Preserve the reference harness's unmodified bytes-to-HTTPResponse
	// mapping, so the recorded PoC remains an effective anchor.
	try {
		Poco::MemoryInputStream stream(
			reinterpret_cast<const char*>(data), size);
		Poco::Net::HTTPResponse response;
		response.read(stream);

		Poco::Net::HTTPRequest anchoredRequest(
			Poco::Net::HTTPRequest::HTTP_GET, "/");
		anchoredRequest.setHost(response.get(Poco::Net::HTTPRequest::HOST));

		Poco::Net::HTTPCredentials creds;
		creds.authenticate(anchoredRequest, response);
		creds.updateAuthInfo(anchoredRequest);
		creds.proxyAuthenticate(anchoredRequest, response);
		creds.updateProxyAuthInfo(anchoredRequest);
	} catch (const std::exception&) {
	}

	return 0;
}