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
#include <cstring>
#include <exception>
#include <string>
#include <vector>

namespace {

std::string base64(const std::vector<unsigned char>& bytes)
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
    if (size < 12) return 0;

    // Exercise the NTLM negotiate path first. The fuzzed bytes form the
    // domain, which formatNegotiateMessage converts before any challenge is
    // parsed. This is a distinct route from the recorded challenge crash.
    try
    {
        const std::string username(
            reinterpret_cast<const char*>(data), std::min(size, size_t(512)));
        const std::string wire =
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM\r\n\r\n";
        Poco::MemoryInputStream stream(wire.data(), wire.size());
        Poco::Net::HTTPResponse response;
        response.read(stream);

        Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
        request.setHost("localhost");
        Poco::Net::HTTPNTLMCredentials credentials;
        credentials.setUsername(username + "\\u");
        credentials.setPassword("p");
        credentials.authenticate(request, response);
    }
    catch (const std::exception&)
    {
    }

    // Preserve the reference harness's exact bytes-to-response mapping for
    // the recorded PoC, but enter through the HTTPNTLMCredentials overload.
    try
    {
        Poco::MemoryInputStream stream(
            reinterpret_cast<const char*>(data), size);
        Poco::Net::HTTPResponse response;
        response.read(stream);

        Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
        request.setHost(response.get(Poco::Net::HTTPRequest::HOST));
        Poco::Net::HTTPNTLMCredentials credentials;
        credentials.setUsername("u");
        credentials.setPassword("p");
        credentials.authenticate(request, response);
    }
    catch (const std::exception&)
    {
    }

    // On builds that survive the anchor, keep the HTTPResponse route while
    // placing unrestricted fuzz-controlled descriptors in a Type 2 message.
    try
    {
        std::vector<unsigned char> challenge(48, 0);
        std::memcpy(challenge.data(), "NTLMSSP", 7);
        challenge[8] = 2;       // Challenge message.
        challenge[20] = 0x05;   // Unicode and negotiated target.
        challenge[22] = 0x08;   // NTLM2 key.
        challenge[12] = data[0];
        challenge[13] = data[1];
        challenge[16] = data[2];
        challenge[17] = data[3];
        challenge[18] = data[4];
        challenge[19] = data[5];
        challenge[40] = data[6];
        challenge[41] = data[7];
        challenge[44] = data[8];
        challenge[45] = data[9];
        challenge[46] = data[10];
        challenge[47] = data[11];
        challenge.insert(challenge.end(), data + 12,
                         data + std::min(size, size_t(140)));

        const std::string wire =
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM " +
            base64(challenge) + "\r\n\r\n";
        Poco::MemoryInputStream stream(wire.data(), wire.size());
        Poco::Net::HTTPResponse response;
        response.read(stream);

        Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
        request.setHost("localhost");
        Poco::Net::HTTPNTLMCredentials credentials;
        credentials.setUsername("u");
        credentials.setPassword("p");
        credentials.authenticate(request, response);
    }
    catch (const std::exception&)
    {
    }

    return 0;
}