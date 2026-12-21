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

namespace {

void append16(std::string& out, std::uint16_t value)
{
    out.push_back(static_cast<char>(value));
    out.push_back(static_cast<char>(value >> 8));
}

void append32(std::string& out, std::uint32_t value)
{
    append16(out, static_cast<std::uint16_t>(value));
    append16(out, static_cast<std::uint16_t>(value >> 16));
}

std::string base64(const std::string& bytes)
{
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((bytes.size() + 2) / 3) * 4);

    for (std::size_t i = 0; i < bytes.size(); i += 3)
    {
        const unsigned a = static_cast<unsigned char>(bytes[i]);
        const unsigned b = i + 1 < bytes.size()
            ? static_cast<unsigned char>(bytes[i + 1]) : 0;
        const unsigned c = i + 2 < bytes.size()
            ? static_cast<unsigned char>(bytes[i + 2]) : 0;
        out.push_back(alphabet[a >> 2]);
        out.push_back(alphabet[((a & 3) << 4) | (b >> 4)]);
        out.push_back(i + 1 < bytes.size()
            ? alphabet[((b & 15) << 2) | (c >> 6)] : '=');
        out.push_back(i + 2 < bytes.size() ? alphabet[c & 63] : '=');
    }
    return out;
}

std::uint16_t input16(const uint8_t* data, std::size_t at)
{
    return static_cast<std::uint16_t>(
        static_cast<unsigned>(data[at]) |
        (static_cast<unsigned>(data[at + 1]) << 8));
}

std::uint32_t input32(const uint8_t* data, std::size_t at)
{
    return static_cast<std::uint32_t>(data[at]) |
        (static_cast<std::uint32_t>(data[at + 1]) << 8) |
        (static_cast<std::uint32_t>(data[at + 2]) << 16) |
        (static_cast<std::uint32_t>(data[at + 3]) << 24);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 18) return 0;

    // Exercise the negotiation-message route before presenting a challenge.
    // The fuzz bytes form the domain that negotiation converts to UTF-16.
    try
    {
        const std::string text =
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM\r\n\r\n";
        Poco::MemoryInputStream stream(text.data(), text.size());
        Poco::Net::HTTPResponse response;
        response.read(stream);

        Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
        Poco::Net::HTTPNTLMCredentials credentials;
        const std::size_t domainSize = size < 24 ? size : 24;
        credentials.setUsername(
            std::string(reinterpret_cast<const char*>(data), domainSize) +
            "\\user");
        credentials.authenticate(request, response);
    }
    catch (const std::exception&)
    {
    }

    // Build a Type 2 challenge whose valid target permits parsing to proceed
    // to the independently controlled target-info descriptor. Neither its
    // offset nor its length is restricted to the size of the message.
    try
    {
        std::string challenge("NTLMSSP", 7);
        challenge.push_back('\0');
        append32(challenge, 2);

        append16(challenge, 2);
        append16(challenge, 2);
        append32(challenge, 48);
        append32(challenge, 0x00080005); // Unicode, target, NTLM2 key
        challenge.append(reinterpret_cast<const char*>(data + 10), 8);
        challenge.append(8, '\0');

        append16(challenge, input16(data, 4));
        append16(challenge, input16(data, 6));
        append32(challenge, input32(data, 0));

        challenge.push_back(static_cast<char>(data[8]));
        challenge.push_back(static_cast<char>(data[9]));
        const std::size_t payloadSize = size < 256 ? size : 256;
        challenge.append(reinterpret_cast<const char*>(data), payloadSize);

        const std::string text =
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM " +
            base64(challenge) + "\r\n\r\n";
        Poco::MemoryInputStream stream(text.data(), text.size());
        Poco::Net::HTTPResponse response;
        response.read(stream);

        Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
        Poco::Net::HTTPNTLMCredentials credentials;
        credentials.authenticate(request, response);
    }
    catch (const std::exception&)
    {
    }

    // Preserve the reference target's unmodified bytes-to-response mapping
    // for the recorded seed, but enter through the response overload directly.
    try
    {
        Poco::MemoryInputStream stream(
            reinterpret_cast<const char*>(data), size);
        Poco::Net::HTTPResponse response;
        response.read(stream);

        Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
        request.setHost(response.get(Poco::Net::HTTPRequest::HOST));

        Poco::Net::HTTPNTLMCredentials credentials;
        credentials.authenticate(request, response);
    }
    catch (const std::exception&)
    {
    }

    return 0;
}