#include "Poco/MemoryStream.h"
#include "Poco/Net/EscapeHTMLStream.h"
#include "Poco/Net/HTMLForm.h"
#include "Poco/Net/HTTPCredentials.h"
#include "Poco/Net/HTTPRequest.h"
#include "Poco/Net/HTTPResponse.h"
#include "Poco/Net/OAuth10Credentials.h"
#include "Poco/Net/OAuth20Credentials.h"
#include "Poco/NullStream.h"

#include "Poco/Net/HTTPNTLMCredentials.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <string>
#include <vector>

namespace {

std::string base64ForChallenge(const std::vector<unsigned char>& bytes)
{
	static const char alphabet[] =
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	std::string result;
	result.reserve(((bytes.size() + 2) / 3) * 4);

	for (std::size_t i = 0; i < bytes.size(); i += 3)
	{
		std::uint32_t value = std::uint32_t(bytes[i]) << 16;
		if (i + 1 < bytes.size()) value |= std::uint32_t(bytes[i + 1]) << 8;
		if (i + 2 < bytes.size()) value |= bytes[i + 2];

		result += alphabet[(value >> 18) & 63];
		result += alphabet[(value >> 12) & 63];
		result += i + 1 < bytes.size() ? alphabet[(value >> 6) & 63] : '=';
		result += i + 2 < bytes.size() ? alphabet[value & 63] : '=';
	}
	return result;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	if (size < 20) return 0;

	Poco::Net::HTTPNTLMCredentials credentials;

	// Exercise the negotiate-message formatter with input-derived domain bytes
	// before presenting either challenge. This is the first step of the same
	// credential object's NTLM exchange.
	try
	{
		const std::size_t domainLength = size < 96 ? size : 96;
		std::string username(reinterpret_cast<const char*>(data), domainLength);
		username += "\\u";
		credentials.setUsername(username);
		credentials.setPassword("p");

		Poco::Net::HTTPRequest negotiateRequest(
			Poco::Net::HTTPRequest::HTTP_GET, "/");
		credentials.authenticate(negotiateRequest, std::string());
	}
	catch (const std::exception&)
	{
	}

	// Construct a Type 2 challenge. Both descriptors retain their complete
	// fuzzed lengths and 32-bit offsets; neither span is normalized to fit.
	std::size_t payloadLength = size - 20;
	if (payloadLength > 256) payloadLength = 256;
	std::vector<unsigned char> challenge(48 + payloadLength, 0);
	std::memcpy(challenge.data(), "NTLMSSP", 7);
	challenge[8] = 2;

	std::memcpy(challenge.data() + 12, data, 8); // Target descriptor.
	std::uint32_t flags = 0x00080005u;           // Unicode, target, NTLM2 key.
	for (unsigned i = 0; i < 4; ++i)
		flags |= std::uint32_t(data[8 + i]) << (8 * i);
	for (unsigned i = 0; i < 4; ++i)
		challenge[20 + i] = static_cast<unsigned char>(flags >> (8 * i));

	std::memcpy(challenge.data() + 24, data + 8, 8);  // Server challenge.
	std::memcpy(challenge.data() + 40, data + 12, 8); // Target-info descriptor.
	if (payloadLength)
		std::memcpy(challenge.data() + 48, data + 20, payloadLength);

	const std::string responseText =
		"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM " +
		base64ForChallenge(challenge) + "\r\n\r\n";
	try
	{
		Poco::MemoryInputStream stream(responseText.data(), responseText.size());
		Poco::Net::HTTPResponse response;
		response.read(stream);
		Poco::Net::HTTPRequest request(
			Poco::Net::HTTPRequest::HTTP_GET, "/");
		credentials.authenticate(request, response);
	}
	catch (const std::exception&)
	{
	}

	// Preserve the reference target's unmodified bytes-to-HTTPResponse mapping
	// for the recorded seed, but enter through the HTTPNTLMCredentials overload.
	try
	{
		Poco::MemoryInputStream stream(
			reinterpret_cast<const char*>(data), size);
		Poco::Net::HTTPResponse response;
		response.read(stream);
		Poco::Net::HTTPRequest request(
			Poco::Net::HTTPRequest::HTTP_GET, "/");
		request.setHost(response.get(Poco::Net::HTTPRequest::HOST));
		credentials.authenticate(request, response);
	}
	catch (const std::exception&)
	{
	}

	return 0;
}