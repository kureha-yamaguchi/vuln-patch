#include "Poco/MemoryStream.h"
#include "Poco/Net/EscapeHTMLStream.h"
#include "Poco/Net/HTMLForm.h"
#include "Poco/Net/HTTPCredentials.h"
#include "Poco/Net/HTTPRequest.h"
#include "Poco/Net/HTTPResponse.h"
#include "Poco/Net/OAuth10Credentials.h"
#include "Poco/Net/OAuth20Credentials.h"
#include "Poco/NullStream.h"

#include <cstddef>
#include <cstdint>
#include <exception>
#include <string>
#include <vector>

namespace {

void put16(std::vector<unsigned char>& bytes, std::size_t at, uint16_t value)
{
    bytes[at] = static_cast<unsigned char>(value);
    bytes[at + 1] = static_cast<unsigned char>(value >> 8);
}

void put32(std::vector<unsigned char>& bytes, std::size_t at, uint32_t value)
{
    for (unsigned i = 0; i != 4; ++i)
        bytes[at + i] = static_cast<unsigned char>(value >> (8 * i));
}

std::string base64(const std::vector<unsigned char>& bytes)
{
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string result;
    result.reserve(((bytes.size() + 2) / 3) * 4);

    for (std::size_t i = 0; i < bytes.size(); i += 3)
    {
        const uint32_t value =
            (uint32_t(bytes[i]) << 16) |
            (i + 1 < bytes.size() ? uint32_t(bytes[i + 1]) << 8 : 0) |
            (i + 2 < bytes.size() ? uint32_t(bytes[i + 2]) : 0);
        result += alphabet[(value >> 18) & 63];
        result += alphabet[(value >> 12) & 63];
        result += i + 1 < bytes.size() ? alphabet[(value >> 6) & 63] : '=';
        result += i + 2 < bytes.size() ? alphabet[value & 63] : '=';
    }
    return result;
}

void authenticateChallenge(const std::vector<unsigned char>& message)
{
    const std::string wire =
        "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate:NTLM " +
        base64(message) + "\r\n\r\n";

    try
    {
        Poco::MemoryInputStream stream(wire.data(), wire.size());
        Poco::Net::HTTPResponse response;
        response.read(stream);

        Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
        request.setHost(response.get(Poco::Net::HTTPRequest::HOST));

        Poco::Net::HTTPCredentials creds;
        creds.authenticate(request, response);
    }
    catch (const std::exception&)
    {
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size >= 6)
    {
        // A complete Type 2 message: the target is always in-buffer UTF-16.
        std::vector<unsigned char> message(48, 0);
        const char signature[] = "NTLMSSP";
        for (unsigned i = 0; i != 7; ++i)
            message[i] = static_cast<unsigned char>(signature[i]);
        put32(message, 8, 2);

        const std::size_t targetChars = size < 8 ? size : 8;
        put16(message, 12, static_cast<uint16_t>(targetChars * 2));
        put16(message, 14, static_cast<uint16_t>(targetChars * 2));
        put32(message, 16, 48);
        // Unicode, target, NTLM, NTLM2 key, and target-info negotiation.
        put32(message, 20, 0x00880205);
        for (unsigned i = 0; i != 8; ++i)
            message[24 + i] = data[i % size];

        for (std::size_t i = 0; i < targetChars; ++i)
        {
            message.push_back(data[i]);
            message.push_back(0);
        }

        const uint32_t infoAt = static_cast<uint32_t>(message.size());
        const std::size_t infoBytes = size < 24 ? size : 24;
        for (std::size_t i = 0; i < infoBytes; ++i)
            message.push_back(data[i]);
        for (unsigned i = 0; i != 4; ++i)
            message.push_back(0);

        const uint16_t validInfoLength =
            static_cast<uint16_t>(infoBytes + 4);
        put16(message, 40, validInfoLength);
        put16(message, 42, validInfoLength);
        put32(message, 44, infoAt);

        // First exercise the complete authentication path with fuzzed target
        // and target-info bytes, including NTLMv2 hashing.
        authenticateChallenge(message);

        const uint16_t length =
            uint16_t(data[0]) | (uint16_t(data[1]) << 8);
        const uint32_t offset =
            uint32_t(data[2]) | (uint32_t(data[3]) << 8) |
            (uint32_t(data[4]) << 16) | (uint32_t(data[5]) << 24);

        // Both descriptor fields retain their full input-controlled ranges.
        put16(message, 40, length);
        put16(message, 42, length);
        put32(message, 44, offset);
        authenticateChallenge(message);

        // Also probe offsets close to the 32-bit wrap boundary. The fuzzed
        // low-byte displacement controls whether the wrapped sum is in range.
        put32(message, 44, uint32_t(0) - uint32_t(length) + data[2]);
        authenticateChallenge(message);
    }

    // Preserve the reference target's raw bytes-to-HTTPResponse mapping for
    // the recorded PoC and for mutations of its original HTTP route.
    try
    {
        Poco::MemoryInputStream stream(
            reinterpret_cast<const char*>(data), size);
        Poco::Net::HTTPResponse response;
        response.read(stream);

        Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
        request.setHost(response.get(Poco::Net::HTTPRequest::HOST));

        Poco::Net::HTTPCredentials creds;
        creds.authenticate(request, response);
        creds.updateAuthInfo(request);
        creds.proxyAuthenticate(request, response);
        creds.updateProxyAuthInfo(request);
    }
    catch (const std::exception&)
    {
    }

    return 0;
}