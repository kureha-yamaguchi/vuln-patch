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

void put16(std::vector<unsigned char>& out, std::uint16_t value)
{
    out.push_back(static_cast<unsigned char>(value));
    out.push_back(static_cast<unsigned char>(value >> 8));
}

void put32(std::vector<unsigned char>& out, std::uint32_t value)
{
    put16(out, static_cast<std::uint16_t>(value));
    put16(out, static_cast<std::uint16_t>(value >> 16));
}

std::uint16_t get16(const uint8_t* p)
{
    return static_cast<std::uint16_t>(p[0] | (std::uint16_t(p[1]) << 8));
}

std::uint32_t get32(const uint8_t* p)
{
    return std::uint32_t(p[0]) | (std::uint32_t(p[1]) << 8) |
           (std::uint32_t(p[2]) << 16) | (std::uint32_t(p[3]) << 24);
}

std::string base64(const std::vector<unsigned char>& bytes)
{
    static constexpr char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string result;
    result.reserve(((bytes.size() + 2) / 3) * 4);

    for (std::size_t i = 0; i < bytes.size(); i += 3)
    {
        const unsigned value = (unsigned(bytes[i]) << 16) |
            (i + 1 < bytes.size() ? unsigned(bytes[i + 1]) << 8 : 0) |
            (i + 2 < bytes.size() ? unsigned(bytes[i + 2]) : 0);
        result.push_back(alphabet[(value >> 18) & 63]);
        result.push_back(alphabet[(value >> 12) & 63]);
        result.push_back(i + 1 < bytes.size() ? alphabet[(value >> 6) & 63] : '=');
        result.push_back(i + 2 < bytes.size() ? alphabet[value & 63] : '=');
    }
    return result;
}

std::vector<unsigned char> challenge(const uint8_t* data, std::size_t size,
                                     std::uint16_t infoLength,
                                     std::uint32_t infoOffset, bool validInfo)
{
    std::vector<unsigned char> message;
    message.reserve(54);

    for (unsigned char c : {'N', 'T', 'L', 'M', 'S', 'S', 'P', '\0'})
        message.push_back(c);
    put32(message, 2);                 // Type 2
    put16(message, 2);                 // In-buffer UTF-16 target
    put16(message, 2);
    put32(message, 48);
    put32(message, 0x00880005u);       // Unicode, target, NTLMv2, target info

    for (std::size_t i = 0; i < 8; ++i)
        message.push_back(data[i % size]);
    for (int i = 0; i < 8; ++i)
        message.push_back(0);

    put16(message, validInfo ? 4 : infoLength);
    put16(message, validInfo ? 4 : infoLength);
    put32(message, validInfo ? 50 : infoOffset);

    message.push_back(data[0]);
    message.push_back(data[1]);
    for (std::size_t i = 2; i < 6; ++i)
        message.push_back(data[i]);
    return message;
}

void authenticateChallenge(const std::vector<unsigned char>& message)
{
    const std::string wire =
        "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM " +
        base64(message) + "\r\n\r\n";

    Poco::MemoryInputStream stream(wire.data(), wire.size());
    Poco::Net::HTTPResponse response;
    response.read(stream);

    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Poco::Net::HTTPRequest::HOST));
    Poco::Net::HTTPCredentials credentials;
    credentials.authenticate(request, response);
}

template <typename F>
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
    if (size < 8 || size > 8192)
        return 0;

    const std::uint16_t infoLength = get16(data + size - 6);
    const std::uint32_t rawOffset = get32(data + size - 4);

    // Arithmetic wrapping is intentional: neither fuzz-controlled field is
    // clamped, and the recorded input places the descriptor across the
    // 32-bit boundary.
    const std::uint32_t infoOffset =
        rawOffset - std::uint32_t(infoLength) + 2u;

    // First complete authentication with an in-buffer target-info descriptor.
    // This drives the decoded, fuzz-derived target through NTLMv2 response
    // generation before testing the sibling descriptor.
    catchExceptions([&] {
        authenticateChallenge(challenge(data, size, infoLength, infoOffset, true));
    });

    catchExceptions([&] {
        authenticateChallenge(challenge(data, size, infoLength, infoOffset, false));
    });

    // Preserve the reference harness's direct bytes-to-response mapping for
    // the recorded PoC and mutations of its original HTTP message.
    catchExceptions([&] {
        Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
        Poco::Net::HTTPResponse response;
        response.read(stream);

        Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
        request.setHost(response.get(Poco::Net::HTTPRequest::HOST));

        Poco::Net::HTTPCredentials credentials;
        credentials.authenticate(request, response);
        credentials.updateAuthInfo(request);
        credentials.proxyAuthenticate(request, response);
        credentials.updateProxyAuthInfo(request);
    });

    return 0;
}