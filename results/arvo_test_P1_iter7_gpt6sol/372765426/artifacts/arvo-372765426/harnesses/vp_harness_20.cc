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

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <string>
#include <vector>

namespace {

std::string encodeBase64(const std::vector<unsigned char>& bytes)
{
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string result;
    result.reserve(((bytes.size() + 2) / 3) * 4);

    for (std::size_t i = 0; i < bytes.size(); i += 3)
    {
        unsigned value = static_cast<unsigned>(bytes[i]) << 16;
        if (i + 1 < bytes.size()) value |= static_cast<unsigned>(bytes[i + 1]) << 8;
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
    // Exercise the NTLM negotiation path before the anchored challenge. Its
    // domain comes from this input, and negotiation reaches the NTLM formatter
    // rather than the challenge parser.
    try
    {
        std::string username;
        if (size != 0)
            username.assign(reinterpret_cast<const char*>(data),
                            std::min(size, std::size_t(32)));
        username += "\\user";

        Poco::Net::HTTPNTLMCredentials credentials;
        credentials.setUsername(username);
        credentials.setPassword("password");

        Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
        request.setHost("fuzz.invalid");
        credentials.authenticate(request, std::string());
    }
    catch (const std::exception&)
    {
    }

    // Build a separate, well-formed Type 2 container. The target descriptor
    // points to valid UTF-16 bytes; the *target-info* descriptor instead gets
    // its full 16-bit length and 32-bit offset from the fuzz input.
    if (size >= 10)
    {
        try
        {
            std::vector<unsigned char> challenge(58, 0);
            const char signature[] = "NTLMSSP";
            for (unsigned i = 0; i < 7; ++i)
                challenge[i] = static_cast<unsigned char>(signature[i]);

            challenge[8] = 2;   // Type 2 challenge.
            challenge[12] = 2;  // Target length.
            challenge[14] = 2;  // Target allocated length.
            challenge[16] = 56; // Target offset.
            challenge[20] = 0x05; // Negotiate Unicode and target.
            challenge[22] = 0x08; // Negotiate NTLM2 key.

            challenge[40] = data[0]; // Target-info length.
            challenge[41] = data[1];
            challenge[42] = data[6]; // Target-info allocated length.
            challenge[43] = data[7];
            challenge[44] = data[2]; // Target-info offset, without clamping.
            challenge[45] = data[3];
            challenge[46] = data[4];
            challenge[47] = data[5];
            challenge[56] = data[8];
            challenge[57] = data[9];

            const std::string wire =
                "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM " +
                encodeBase64(challenge) + "\r\n\r\n";
            Poco::MemoryInputStream stream(wire.data(), wire.size());
            Poco::Net::HTTPResponse response;
            response.read(stream);

            Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
            request.setHost("fuzz.invalid");

            Poco::Net::HTTPNTLMCredentials credentials;
            credentials.setUsername("domain\\user");
            credentials.setPassword("password");
            credentials.authenticate(request, response);
        }
        catch (const std::exception&)
        {
        }
    }

    // Preserve the reference harness's raw bytes-to-HTTPResponse mapping for
    // the recorded PoC, but enter through HTTPNTLMCredentials directly.
    try
    {
        Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
        Poco::Net::HTTPResponse response;
        response.read(stream);

        Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
        request.setHost(response.get(Poco::Net::HTTPRequest::HOST));

        Poco::Net::HTTPNTLMCredentials credentials;
        credentials.setUsername("domain\\user");
        credentials.setPassword("password");
        credentials.authenticate(request, response);
    }
    catch (const std::exception&)
    {
    }

    return 0;
}