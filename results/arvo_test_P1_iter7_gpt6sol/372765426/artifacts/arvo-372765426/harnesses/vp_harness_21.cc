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

void put16(std::vector<unsigned char>& bytes, std::size_t pos, std::uint16_t value)
{
    bytes[pos] = static_cast<unsigned char>(value);
    bytes[pos + 1] = static_cast<unsigned char>(value >> 8);
}

void put32(std::vector<unsigned char>& bytes, std::size_t pos, std::uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i)
        bytes[pos + i] = static_cast<unsigned char>(value >> (8 * i));
}

std::string base64(const std::vector<unsigned char>& bytes)
{
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string result;
    result.reserve(((bytes.size() + 2) / 3) * 4);

    for (std::size_t i = 0; i < bytes.size(); i += 3) {
        const std::uint32_t value =
            (std::uint32_t(bytes[i]) << 16) |
            (i + 1 < bytes.size() ? std::uint32_t(bytes[i + 1]) << 8 : 0) |
            (i + 2 < bytes.size() ? std::uint32_t(bytes[i + 2]) : 0);
        result += alphabet[(value >> 18) & 63];
        result += alphabet[(value >> 12) & 63];
        result += i + 1 < bytes.size() ? alphabet[(value >> 6) & 63] : '=';
        result += i + 2 < bytes.size() ? alphabet[value & 63] : '=';
    }
    return result;
}

std::vector<unsigned char> challenge(const std::uint8_t* data,
                                     std::uint16_t infoLength,
                                     std::uint32_t infoOffset)
{
    // Type 2, Unicode, target present, and NTLMv2 session security.
    std::vector<unsigned char> bytes(50, 0);
    std::memcpy(bytes.data(), "NTLMSSP", 7);
    put32(bytes, 8, 2);
    put16(bytes, 12, 2);
    put16(bytes, 14, 2);
    put32(bytes, 16, 48);
    put32(bytes, 20, 0x00080005);
    for (unsigned i = 0; i < 8; ++i)
        bytes[24 + i] = data[i];
    put16(bytes, 40, infoLength);
    put16(bytes, 42, infoLength);
    put32(bytes, 44, infoOffset);
    bytes[48] = data[0];
    bytes[49] = data[1];
    return bytes;
}

void authenticateChallenge(const std::vector<unsigned char>& bytes,
                           const std::string& username)
{
    const std::string wire =
        "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM " +
        base64(bytes) + "\r\n\r\n";
    Poco::MemoryInputStream stream(wire.data(), wire.size());
    Poco::Net::HTTPResponse response;
    response.read(stream);

    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    Poco::Net::HTTPNTLMCredentials credentials;
    credentials.setUsername(username);
    credentials.setPassword("password");
    credentials.authenticate(request, response);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data,
                                       std::size_t size)
{
    if (size < 8 || size > 4096)
        return 0;

    const std::size_t domainSize = size < 8 ? size : 8;
    const std::string username(
        reinterpret_cast<const char*>(data), domainSize);
    const std::string account = username + "\\user";

    // Exercise negotiation, including formatNegotiateMessage, before the
    // recorded response can reach its original crashing path.
    try {
        Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
        Poco::Net::HTTPNTLMCredentials credentials;
        credentials.setUsername(account);
        credentials.setPassword("password");
        credentials.authenticate(request, std::string());
    } catch (const std::exception&) {
    }

    // A well-formed challenge takes the same fuzz-derived target bytes
    // beyond parsing into NTLMv2 hashing and message formatting.
    try {
        authenticateChallenge(challenge(data, 0, 50), account);
    } catch (const std::exception&) {
    }

    // Independently fuzz the target-info descriptor. Neither its 16-bit
    // length nor its 32-bit offset is restricted to an in-bounds value.
    const std::uint16_t infoLength =
        std::uint16_t(data[0]) | (std::uint16_t(data[1]) << 8);
    const std::uint32_t infoOffset =
        std::uint32_t(data[2]) |
        (std::uint32_t(data[3]) << 8) |
        (std::uint32_t(data[4]) << 16) |
        (std::uint32_t(data[5]) << 24);
    try {
        authenticateChallenge(challenge(data, infoLength, infoOffset), account);
    } catch (const std::exception&) {
    }

    // Preserve the reference target's exact input-to-response mapping for
    // the recorded PoC, but enter through the HTTPNTLMCredentials overload.
    try {
        Poco::MemoryInputStream stream(
            reinterpret_cast<const char*>(data), size);
        Poco::Net::HTTPResponse response;
        response.read(stream);

        Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
        request.setHost(response.get(Poco::Net::HTTPRequest::HOST));

        Poco::Net::HTTPNTLMCredentials credentials;
        credentials.setUsername(account);
        credentials.setPassword("password");
        credentials.authenticate(request, response);
    } catch (const std::exception&) {
    }

    return 0;
}