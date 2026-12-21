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

namespace {

std::string base64ForHeader(const std::string& bytes)
{
	const char alphabet[] =
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	std::string result;
	result.reserve(((bytes.size() + 2) / 3) * 4);

	for (std::size_t i = 0; i < bytes.size(); i += 3)
	{
		const unsigned a = static_cast<unsigned char>(bytes[i]);
		const unsigned b = i + 1 < bytes.size()
			? static_cast<unsigned char>(bytes[i + 1]) : 0;
		const unsigned c = i + 2 < bytes.size()
			? static_cast<unsigned char>(bytes[i + 2]) : 0;
		const unsigned triple = (a << 16) | (b << 8) | c;

		result += alphabet[(triple >> 18) & 63];
		result += alphabet[(triple >> 12) & 63];
		result += i + 1 < bytes.size() ? alphabet[(triple >> 6) & 63] : '=';
		result += i + 2 < bytes.size() ? alphabet[triple & 63] : '=';
	}
	return result;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	if (size < 6 || size > 4096) return 0;

	// Preserve the reference harness's raw bytes-to-HTTPResponse mapping.
	Poco::Net::HTTPResponse original;
	try
	{
		Poco::MemoryInputStream stream(
			reinterpret_cast<const char*>(data), size);
		original.read(stream);
	}
	catch (const std::exception&)
	{
		return 0;
	}

	const std::string username =
		original.get("WWW-Authenticate") + "\\user";
	const std::string host = original.get(Poco::Net::HTTPRequest::HOST);

	// Exercise the previously unvisited NTLM negotiate formatter first.
	// Its domain comes from the fuzzed authentication header, not a constant.
	try
	{
		Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
		request.setHost(host);
		Poco::Net::HTTPNTLMCredentials credentials;
		credentials.setUsername(username);
		credentials.setPassword("p");
		credentials.authenticate(request, std::string());
	}
	catch (const std::exception&)
	{
	}

	// Also supply the HTTPResponse overload with a well-formed Type 2
	// container. The target offset retains all 32 fuzz-controlled bits and
	// the target length retains all 16 bits; neither is made safe here.
	std::string challenge(48, '\0');
	challenge.replace(0, 7, "NTLMSSP");
	challenge[8] = 2;
	challenge[12] = challenge[14] = static_cast<char>(data[4]);
	challenge[13] = challenge[15] = static_cast<char>(data[5]);
	for (std::size_t i = 0; i < 4; ++i)
		challenge[16 + i] = static_cast<char>(data[i]);
	challenge[20] = 0x05; // Unicode and negotiated target
	challenge[22] = 0x08; // NTLM2 key
	for (std::size_t i = 0; i < 8 && i + 6 < size; ++i)
		challenge[24 + i] = static_cast<char>(data[i + 6]);
	challenge[44] = 48; // Empty target-info descriptor
	challenge.append(reinterpret_cast<const char*>(data + 6), size - 6);

	const std::string wire =
		"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM " +
		base64ForHeader(challenge) + "\r\n\r\n";
	try
	{
		Poco::MemoryInputStream stream(wire.data(), wire.size());
		Poco::Net::HTTPResponse response;
		response.read(stream);

		Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
		request.setHost(host);
		Poco::Net::HTTPNTLMCredentials credentials;
		credentials.setUsername(username);
		credentials.setPassword("p");
		credentials.authenticate(request, response);
	}
	catch (const std::exception&)
	{
	}

	// Keep the recorded PoC's original, unencoded HTTP response intact as
	// the anchor, but enter through HTTPNTLMCredentials directly.
	try
	{
		Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
		request.setHost(host);
		Poco::Net::HTTPNTLMCredentials credentials;
		credentials.setUsername(username);
		credentials.setPassword("p");
		credentials.authenticate(request, original);
	}
	catch (const std::exception&)
	{
	}
	return 0;
}