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

void authenticateResponse(Poco::Net::HTTPNTLMCredentials& credentials,
                          const std::string& wireResponse)
{
    Poco::MemoryInputStream stream(wireResponse.data(), wireResponse.size());
    Poco::Net::HTTPResponse response;
    response.read(stream);

    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    request.setHost("localhost");
    credentials.authenticate(request, response);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    // Exercise the no-challenge negotiation path *before* the crash anchor.
    // The input-derived domain is processed by NTLM's negotiate formatter.
    try
    {
        Poco::Net::HTTPNTLMCredentials credentials;
        const std::size_t domainSize = size < 64 ? size : 64;
        credentials.setUsername(
            std::string(reinterpret_cast<const char*>(data), domainSize) +
            "\\user");
        credentials.setPassword("password");
        credentials.setHost("localhost");
        authenticateResponse(
            credentials,
            "HTTP/1.1 401 Unauthorized\r\n"
            "WWW-Authenticate: NTLM\r\n\r\n");
    }
    catch (const std::exception&)
    {
    }

    // Independently exercise the target-info descriptor. Its offset and
    // length retain their complete fuzz-controlled 32- and 16-bit ranges;
    // the target descriptor is empty, so this is not merely the PoC's
    // UTF-16 target conversion repeated.
    if (size >= 16)
    {
        try
        {
            std::string challenge(48, '\0');
            const char signature[] = "NTLMSSP";
            for (std::size_t i = 0; i < 7; ++i) challenge[i] = signature[i];
            challenge[8] = 2;   // NTLM Type 2
            challenge[16] = 48; // Empty target descriptor, valid offset
            challenge[20] = 5;  // Negotiate Unicode and target
            challenge[22] = 8;  // Negotiate NTLM2 key

            for (std::size_t i = 0; i < 8; ++i)
                challenge[24 + i] = static_cast<char>(data[6 + i]);

            challenge[40] = challenge[42] = static_cast<char>(data[0]);
            challenge[41] = challenge[43] = static_cast<char>(data[1]);
            for (std::size_t i = 0; i < 4; ++i)
                challenge[44 + i] = static_cast<char>(data[2 + i]);

            const std::size_t payloadSize =
                size - 16 < 128 ? size - 16 : 128;
            challenge.append(
                reinterpret_cast<const char*>(data + 16), payloadSize);

            Poco::Net::HTTPNTLMCredentials credentials;
            credentials.setUsername("user");
            credentials.setPassword("password");
            credentials.setHost("localhost");
            authenticateResponse(
                credentials,
                "HTTP/1.1 401 Unauthorized\r\n"
                "WWW-Authenticate: NTLM " + base64(challenge) + "\r\n\r\n");
        }
        catch (const std::exception&)
        {
        }
    }

    // Preserve the reference harness's exact bytes-to-response mapping for
    // the recorded PoC, but enter through the HTTPNTLMCredentials overload.
    try
    {
        Poco::MemoryInputStream stream(
            reinterpret_cast<const char*>(data), size);
        Poco::Net::HTTPResponse response;
        response.read(stream);

        Poco::Net::HTTPRequest request(
            Poco::Net::HTTPRequest::HTTP_GET, "/");
        request.setHost(response.get(Poco::Net::HTTPRequest::HOST));

        Poco::Net::HTTPNTLMCredentials credentials;
        credentials.setUsername("user");
        credentials.setPassword("password");
        credentials.setHost(request.getHost());
        credentials.authenticate(request, response);
    }
    catch (const std::exception&)
    {
    }

    return 0;
}