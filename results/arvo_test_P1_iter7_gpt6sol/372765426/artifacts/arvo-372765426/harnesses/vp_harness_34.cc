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

std::string encodeBase64(const std::string& bytes)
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
    if (size < 12 || size > 4096) return 0;

    // Independently package the fuzzed descriptor and flags as an NTLM Type 2
    // challenge. The descriptor bytes are copied without narrowing their range.
    std::string challenge(48, '\0');
    challenge.replace(0, 7, "NTLMSSP");
    challenge[8] = '\x02';
    for (std::size_t i = 0; i < 8; ++i)
        challenge[12 + i] = static_cast<char>(data[i]);
    for (std::size_t i = 0; i < 4; ++i)
        challenge[20 + i] = static_cast<char>(data[8 + i]);
    for (std::size_t i = 0; i < 8; ++i)
        challenge[24 + i] = static_cast<char>(data[(12 + i) % size]);
    challenge.append(reinterpret_cast<const char*>(data), size);
    const std::string generatedToken = encodeBase64(challenge);

    // Preserve the reference harness's unmodified bytes-to-response mapping:
    // the recorded PoC is an HTTP response, not a raw NTLM token.
    Poco::Net::HTTPResponse response;
    bool parsed = false;
    try
    {
        Poco::MemoryInputStream stream(
            reinterpret_cast<const char*>(data), size);
        response.read(stream);
        parsed = true;
    }
    catch (const std::exception&)
    {
    }

    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    if (parsed) request.setHost(response.get(Poco::Net::HTTPRequest::HOST));

    Poco::Net::HTTPNTLMCredentials ntlm;
    const std::size_t usernameLength = size < 32 ? size : 32;
    std::string username(reinterpret_cast<const char*>(data), usernameLength);
    username += "\\user";
    ntlm.setUsername(username);
    ntlm.setPassword("password");

    // Exercise the negotiation mode, including NTLM message formatting,
    // before either challenge can reproduce the recorded crash.
    try
    {
        ntlm.authenticate(request, std::string());
    }
    catch (const std::exception&)
    {
    }

    try
    {
        ntlm.authenticate(request, generatedToken);
    }
    catch (const std::exception&)
    {
    }

    if (parsed)
    {
        try
        {
            const Poco::Net::HTTPResponse& parsedResponse = response;
            Poco::Net::HTTPResponse::ConstIterator it =
                parsedResponse.find("WWW-Authenticate");
            if (it != parsedResponse.end() &&
                it->second.compare(0, 5, "NTLM ") == 0)
            {
                // Match HTTPCredentials' extraction, but enter through the
                // direct challenge-parameter overload.
                ntlm.authenticate(request, it->second.substr(5));
            }
        }
        catch (const std::exception&)
        {
        }

        try
        {
            Poco::Net::HTTPRequest original(
                Poco::Net::HTTPRequest::HTTP_GET, "/");
            original.setHost(response.get(Poco::Net::HTTPRequest::HOST));
            Poco::Net::HTTPCredentials credentials;
            credentials.authenticate(original, response);
        }
        catch (const std::exception&)
        {
        }
    }

    return 0;
}