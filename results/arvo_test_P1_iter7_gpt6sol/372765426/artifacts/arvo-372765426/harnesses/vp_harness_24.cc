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

void put16(std::string& bytes, std::size_t at, std::uint16_t value)
{
    bytes[at] = static_cast<char>(value);
    bytes[at + 1] = static_cast<char>(value >> 8);
}

void put32(std::string& bytes, std::size_t at, std::uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i)
        bytes[at + i] = static_cast<char>(value >> (8 * i));
}

std::string base64(const std::string& bytes)
{
    static const char alphabet[] =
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

        result += alphabet[a >> 2];
        result += alphabet[((a & 3) << 4) | (b >> 4)];
        result += i + 1 < bytes.size()
            ? alphabet[((b & 15) << 2) | (c >> 6)] : '=';
        result += i + 2 < bytes.size() ? alphabet[c & 63] : '=';
    }
    return result;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 6 || size > 4096) return 0;

    // Exercise negotiation before the crashing challenge. The input becomes
    // the domain, so formatNegotiateMessage processes fuzz-controlled bytes.
    try
    {
        const std::string wire =
            "HTTP/1.1 401 Unauthorized\r\n"
            "WWW-Authenticate: NTLM\r\n\r\n";
        Poco::MemoryInputStream stream(wire.data(), wire.size());
        Poco::Net::HTTPResponse response;
        response.read(stream);

        Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
        request.setHost("localhost");

        Poco::Net::HTTPNTLMCredentials creds;
        std::string username(reinterpret_cast<const char*>(data), size);
        username += "\\user";
        creds.setUsername(username);
        creds.setPassword("password");
        creds.authenticate(request, response);

        // Also enter the empty-parameter negotiation mode explicitly if the
        // response parser did not select it.
        creds.authenticate(request, std::string());
    }
    catch (const std::exception&)
    {
    }

    // Construct a Type 2 challenge with a valid, two-byte Unicode target.
    // The separate target-info descriptor retains the full fuzzed offset and
    // length ranges, probing its offset-plus-length check independently.
    try
    {
        const std::uint32_t infoOffset =
            std::uint32_t(data[0]) |
            (std::uint32_t(data[1]) << 8) |
            (std::uint32_t(data[2]) << 16) |
            (std::uint32_t(data[3]) << 24);
        const std::uint16_t infoLength =
            std::uint16_t(data[4]) | (std::uint16_t(data[5]) << 8);

        std::string challenge(48, '\0');
        challenge.replace(0, 8, std::string("NTLMSSP\0", 8));
        put32(challenge, 8, 2);          // Type 2
        put16(challenge, 12, 2);         // Target length
        put16(challenge, 14, 2);
        put32(challenge, 16, 48);        // Target follows the header
        put32(challenge, 20, 0x00080005); // Unicode, target, NTLM2 key
        put16(challenge, 40, infoLength);
        put16(challenge, 42, infoLength);
        put32(challenge, 44, infoOffset);
        challenge += static_cast<char>(data[0]);
        challenge += static_cast<char>(data[1]);

        const std::string wire =
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM " +
            base64(challenge) + "\r\n\r\n";
        Poco::MemoryInputStream stream(wire.data(), wire.size());
        Poco::Net::HTTPResponse response;
        response.read(stream);

        Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
        request.setHost("localhost");
        Poco::Net::HTTPNTLMCredentials creds;
        creds.setUsername("user");
        creds.setPassword("password");
        creds.authenticate(request, response);
    }
    catch (const std::exception&)
    {
    }

    // Preserve the reference target's byte-to-response mapping for the PoC.
    // Enter through the HTTPNTLMCredentials response overload, not through
    // HTTPCredentials dispatch.
    try
    {
        Poco::MemoryInputStream stream(
            reinterpret_cast<const char*>(data), size);
        Poco::Net::HTTPResponse response;
        response.read(stream);

        Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
        request.setHost(response.get(Poco::Net::HTTPRequest::HOST));

        Poco::Net::HTTPNTLMCredentials creds;
        creds.setUsername("user");
        creds.setPassword("password");
        creds.authenticate(request, response);
    }
    catch (const std::exception&)
    {
    }

    return 0;
}