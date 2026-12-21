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

// Encode only the constructed challenge's HTTP transport envelope. The
// recorded input is separately passed to MemoryInputStream unchanged.
std::string base64Envelope(const std::string& bytes)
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
    // Exercise the NTLM negotiate path before presenting any challenge. The
    // fuzzed domain reaches formatNegotiateMessage, a route distinct from
    // parsing the recorded challenge.
    if (size >= 16)
    {
        try
        {
            const size_t domainSize = size < 32 ? size : 32;
            std::string username(
                reinterpret_cast<const char*>(data), domainSize);
            username += "\\user";

            Poco::Net::HTTPRequest request(
                Poco::Net::HTTPRequest::HTTP_GET, "/");
            request.setHost("localhost");
            Poco::Net::HTTPResponse noChallenge;
            Poco::Net::HTTPNTLMCredentials ntlm;
            ntlm.setUsername(username);
            ntlm.setPassword("p");
            ntlm.authenticate(request, noChallenge);
        }
        catch (const std::exception&)
        {
        }
    }

    // Construct a Type 2 challenge with both buffer descriptors controlled
    // directly by fuzz bytes. Neither offset nor length is made safe.
    if (size >= 16 && size <= 4096)
    {
        try
        {
            std::string challenge(48, '\0');
            challenge.replace(0, 7, "NTLMSSP");
            challenge[8] = 2; // Type 2
            for (size_t i = 0; i < 4; ++i)
            {
                challenge[16 + i] = static_cast<char>(data[i]);     // target offset
                challenge[44 + i] = static_cast<char>(data[8 + i]); // info offset
            }
            for (size_t i = 0; i < 2; ++i)
            {
                challenge[12 + i] = static_cast<char>(data[4 + i]);  // target length
                challenge[14 + i] = static_cast<char>(data[6 + i]);
                challenge[40 + i] = static_cast<char>(data[12 + i]); // info length
                challenge[42 + i] = static_cast<char>(data[14 + i]);
            }
            challenge[20] = 0x05; // negotiate Unicode and target
            challenge[22] = 0x08; // negotiate NTLM2 key
            challenge.append(
                reinterpret_cast<const char*>(data + 16), size - 16);

            const std::string wire =
                "HTTP/1.1 401 Unauthorized\r\n"
                "WWW-Authenticate: NTLM " +
                base64Envelope(challenge) + "\r\n\r\n";
            Poco::MemoryInputStream stream(wire.data(), wire.size());
            Poco::Net::HTTPResponse response;
            response.read(stream);

            Poco::Net::HTTPRequest request(
                Poco::Net::HTTPRequest::HTTP_GET, "/");
            request.setHost("localhost");
            Poco::Net::HTTPNTLMCredentials ntlm;
            ntlm.setUsername("user");
            ntlm.setPassword("p");
            ntlm.authenticate(request, response);
        }
        catch (const std::exception&)
        {
        }
    }

    // Preserve the reference harness's bytes-to-response mapping for the
    // recorded PoC, but enter through the HTTPNTLMCredentials response API.
    try
    {
        Poco::MemoryInputStream stream(
            reinterpret_cast<const char*>(data), size);
        Poco::Net::HTTPResponse response;
        response.read(stream);

        Poco::Net::HTTPRequest request(
            Poco::Net::HTTPRequest::HTTP_GET, "/");
        request.setHost(response.get(Poco::Net::HTTPRequest::HOST));

        Poco::Net::HTTPNTLMCredentials ntlm;
        ntlm.authenticate(request, response);
    }
    catch (const std::exception&)
    {
    }

    // Retain the original dispatch as an anchor if its header selection
    // differs from the direct response overload for a mutated input.
    try
    {
        Poco::MemoryInputStream stream(
            reinterpret_cast<const char*>(data), size);
        Poco::Net::HTTPResponse response;
        response.read(stream);

        Poco::Net::HTTPRequest request(
            Poco::Net::HTTPRequest::HTTP_GET, "/");
        request.setHost(response.get(Poco::Net::HTTPRequest::HOST));

        Poco::Net::HTTPCredentials credentials;
        credentials.authenticate(request, response);
    }
    catch (const std::exception&)
    {
    }

    return 0;
}