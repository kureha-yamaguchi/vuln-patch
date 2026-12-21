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
#include <exception>
#include <string>
#include <vector>

template <class F>
static void catchExceptions(const F& func)
{
	try
	{
		func();
	}
	catch (const std::exception&)
	{
	}
}

static std::string encodeBase64(const std::vector<unsigned char>& bytes)
{
	static const char alphabet[] =
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	std::string result;
	result.reserve(((bytes.size() + 2) / 3) * 4);

	for (std::size_t i = 0; i < bytes.size(); i += 3)
	{
		const unsigned a = bytes[i];
		const unsigned b = i + 1 < bytes.size() ? bytes[i + 1] : 0;
		const unsigned c = i + 2 < bytes.size() ? bytes[i + 2] : 0;
		result.push_back(alphabet[a >> 2]);
		result.push_back(alphabet[((a & 3) << 4) | (b >> 4)]);
		result.push_back(i + 1 < bytes.size()
			? alphabet[((b & 15) << 2) | (c >> 6)] : '=');
		result.push_back(i + 2 < bytes.size() ? alphabet[c & 63] : '=');
	}
	return result;
}

static void authenticateToken(const std::string& token)
{
	Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
	Poco::Net::HTTPNTLMCredentials credentials;
	credentials.authenticate(request, token);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	if (size > 8192) return 0;

	// Preserve the reference target's response parsing of the recorded seed,
	// but pass its token directly to the NTLM authentication-parameter API.
	catchExceptions([&]
	{
		Poco::MemoryInputStream stream(
			reinterpret_cast<const char*>(data), size);
		Poco::Net::HTTPResponse response;
		response.read(stream);

		const auto it = response.find("WWW-Authenticate");
		if (it != response.end() && it->second.compare(0, 5, "NTLM ") == 0)
		{
			authenticateToken(it->second.substr(5));
		}
	});

	if (size < 28) return 0;

	// Construct a Type-2 token independently of HTTP header parsing. Both
	// descriptor lengths and all 32 bits of both offsets come from the input.
	std::vector<unsigned char> message(48, 0);
	const unsigned char signature[8] = {'N', 'T', 'L', 'M', 'S', 'S', 'P', 0};
	for (std::size_t i = 0; i < 8; ++i) message[i] = signature[i];
	message[8] = 2;

	for (std::size_t i = 0; i < 8; ++i)
	{
		message[12 + i] = data[i];       // Target descriptor.
		message[40 + i] = data[8 + i];   // Target-info descriptor.
	}

	const uint32_t inputFlags =
		uint32_t(data[16]) |
		(uint32_t(data[17]) << 8) |
		(uint32_t(data[18]) << 16) |
		(uint32_t(data[19]) << 24);
	const uint32_t flags = inputFlags | 0x00000004u | 0x00080000u;
	for (std::size_t i = 0; i < 4; ++i)
		message[20 + i] = static_cast<unsigned char>(flags >> (8 * i));

	for (std::size_t i = 0; i < 8; ++i) message[24 + i] = data[20 + i];
	message.insert(message.end(), data + 28, data + size);

	catchExceptions([&] { authenticateToken(encodeBase64(message)); });

	// Independently expose the target-info range when an invalid target
	// descriptor would otherwise cause the parser to return first.
	for (std::size_t i = 0; i < 8; ++i) message[12 + i] = 0;
	catchExceptions([&] { authenticateToken(encodeBase64(message)); });

	return 0;
}