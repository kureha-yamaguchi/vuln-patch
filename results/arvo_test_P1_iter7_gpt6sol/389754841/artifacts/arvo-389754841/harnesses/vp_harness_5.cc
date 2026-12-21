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

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <string>
#include <vector>

namespace {

void append16(std::vector<unsigned char>& out, std::uint16_t value)
{
	out.push_back(static_cast<unsigned char>(value));
	out.push_back(static_cast<unsigned char>(value >> 8));
}

void append32(std::vector<unsigned char>& out, std::uint32_t value)
{
	for (unsigned shift = 0; shift < 32; shift += 8)
		out.push_back(static_cast<unsigned char>(value >> shift));
}

template <class F>
void catchExceptions(const F& func)
{
	try
	{
		func();
	}
	catch (const std::exception&)
	{
	}
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	// Exercise the target-info descriptor separately from the recorded PoC's
	// malformed target descriptor. Do not narrow either fuzzed descriptor field.
	if (size >= 6 && size <= 4096)
	{
		catchExceptions([&] {
			const std::uint16_t infoLength =
				static_cast<std::uint16_t>(data[0]) |
				(static_cast<std::uint16_t>(data[1]) << 8);
			const std::uint32_t infoOffset =
				static_cast<std::uint32_t>(data[2]) |
				(static_cast<std::uint32_t>(data[3]) << 8) |
				(static_cast<std::uint32_t>(data[4]) << 16) |
				(static_cast<std::uint32_t>(data[5]) << 24);

			// Use the public NTLM username splitter to supply an actual,
			// in-bounds target name for this challenge.
			const std::string identity(
				reinterpret_cast<const char*>(data),
				std::min(size, size_t(32)));
			std::string username;
			std::string domain;
			Poco::Net::NTLMCredentials::splitUsername(identity, username, domain);
			const std::string& target = domain.empty() ? username : domain;

			std::vector<unsigned char> challenge = {
				'N', 'T', 'L', 'M', 'S', 'S', 'P', 0,
				2, 0, 0, 0
			};
			append16(challenge, static_cast<std::uint16_t>(target.size()));
			append16(challenge, 0);
			append32(challenge, 48); // Target begins immediately after the header.
			append32(challenge, 0x00880004); // Target, target-info, NTLMv2.
			for (unsigned i = 0; i < 8; ++i)
				challenge.push_back(data[6 + (i % (size - 6 == 0 ? 1 : size - 6))]);
			for (unsigned i = 0; i < 8; ++i)
				challenge.push_back(0); // Reserved.
			append16(challenge, infoLength);
			append16(challenge, 0);
			append32(challenge, infoOffset);
			challenge.insert(challenge.end(), target.begin(), target.end());
			challenge.insert(challenge.end(), data + 6, data + size);

			const std::string responseText =
				"HTTP/1.1 401 Unauthorized\r\n"
				"WWW-Authenticate: NTLM " +
				Poco::Net::NTLMCredentials::toBase64(challenge) +
				"\r\nHost: example.test\r\n\r\n";
			Poco::MemoryInputStream stream(responseText.data(), responseText.size());
			Poco::Net::HTTPResponse response;
			response.read(stream);
			Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
			request.setHost(response.get(Poco::Net::HTTPRequest::HOST));
			Poco::Net::HTTPCredentials creds;
			creds.authenticate(request, response);
		});
	}

	// Preserve the reference harness's raw bytes-to-response mapping so the
	// recorded PoC remains an anchor, without embedding or re-encoding it.
	catchExceptions([&] {
		Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
		Poco::Net::HTTPResponse response;
		response.read(stream);

		Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
		request.setHost(response.get(Poco::Net::HTTPRequest::HOST));

		Poco::Net::HTTPCredentials creds;
		creds.authenticate(request, response);
		creds.updateAuthInfo(request);
		creds.proxyAuthenticate(request, response);
		creds.updateProxyAuthInfo(request);
	});

	return 0;
}