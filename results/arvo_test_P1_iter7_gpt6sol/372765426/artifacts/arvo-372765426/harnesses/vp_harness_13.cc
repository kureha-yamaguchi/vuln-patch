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
#include <vector>

namespace {

std::string base64Wire(const std::vector<unsigned char>& bytes)
{
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string result;
    result.reserve(((bytes.size() + 2) / 3) * 4);

    for (std::size_t i = 0; i < bytes.size(); i += 3)
    {
        const unsigned value =
            (unsigned(bytes[i]) << 16) |
            (i + 1 < bytes.size() ? unsigned(bytes[i + 1]) << 8 : 0) |
            (i + 2 < bytes.size() ? unsigned(bytes[i + 2]) : 0);
        result += alphabet[(value >> 18) & 63];
        result += alphabet[(value >> 12) & 63];
        result += i + 1 < bytes.size() ? alphabet[(value >> 6) & 63] : '=';
        result += i + 2 < bytes.size() ? alphabet[value & 63] : '=';
    }
    return result;
}

void tryDirectChallenge(Poco::Net::HTTPNTLMCredentials& credentials,
                        const std::string& token)
{
    try
    {
        Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
        credentials.authenticate(request, token);
    }
    catch (const std::exception&)
    {
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 22 || size > 8192) return 0;

    Poco::Net::HTTPNTLMCredentials credentials;

    // An empty challenge takes the negotiate-message path, including NTLM's
    // Unicode formatting, before any challenge can reproduce the known crash.
    const std::size_t domainBytes = size < 48 ? size : 48;
    std::vector<unsigned char> domainInput(data, data + domainBytes);
    credentials.setUsername(base64Wire(domainInput) + "\\user");
    credentials.setPassword("password");
    tryDirectChallenge(credentials, std::string());

    // Build Type 2 messages independently of HTTP parsing. Both descriptor
    // lengths come from the input; try its entire 32-bit offset range and a
    // second layout that makes offset-plus-length wraparound easy to reach.
    const std::size_t payloadBytes = size < 64 ? size : 64;
    std::vector<unsigned char> challenge(48 + payloadBytes, 0);
    const unsigned char signature[8] = {'N', 'T', 'L', 'M', 'S', 'S', 'P', 0};
    for (std::size_t i = 0; i < 8; ++i) challenge[i] = signature[i];
    challenge[8] = 2; // NTLM Type 2
    challenge[12] = data[0];
    challenge[13] = data[1];
    challenge[14] = data[2];
    challenge[15] = data[3];
    for (std::size_t i = 0; i < 4; ++i) challenge[16 + i] = data[4 + i];

    // Preserve fuzz control of the flags while selecting the target and
    // Unicode branches. The target-info descriptor at 40 remains empty.
    challenge[20] = data[8] | 0x05;
    challenge[21] = data[9];
    challenge[22] = data[10] | 0x08;
    challenge[23] = data[11];
    for (std::size_t i = 0; i < 8; ++i)
    {
        challenge[24 + i] = data[12 + i];
        challenge[32 + i] = data[(20 + i) % size];
    }
    for (std::size_t i = 0; i < payloadBytes; ++i)
        challenge[48 + i] = data[i];

    tryDirectChallenge(credentials, base64Wire(challenge));

    challenge[18] = 0xff;
    challenge[19] = 0xff;
    tryDirectChallenge(credentials, base64Wire(challenge));

    // Keep the recorded PoC's original bytes-to-HTTPResponse mapping. Extract
    // only the NTLM parameter; the direct overload receives that parameter
    // rather than selecting it through HTTPCredentials.
    try
    {
        Poco::MemoryInputStream stream(
            reinterpret_cast<const char*>(data), size);
        Poco::Net::HTTPResponse response;
        response.read(stream);

        for (Poco::Net::HTTPResponse::ConstIterator it =
                 response.find("WWW-Authenticate");
             it != response.end(); ++it)
        {
            if (it->second.size() >= 5 &&
                it->second.compare(0, 5, "NTLM ") == 0)
            {
                Poco::Net::HTTPRequest request(
                    Poco::Net::HTTPRequest::HTTP_GET, "/");
                request.setHost(response.get(Poco::Net::HTTPRequest::HOST));
                credentials.authenticate(request, it->second.substr(5));
                break;
            }
        }
    }
    catch (const std::exception&)
    {
    }

    return 0;
}