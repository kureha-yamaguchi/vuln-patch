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

std::string encodeToken(const std::vector<unsigned char>& bytes)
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
    if (size < 36 || size > 16384) return 0;

    // Exercise the direct API's negotiate mode first. In particular, this
    // takes the fuzz-controlled username through NTLM username splitting and
    // negotiate-message formatting before any malformed challenge is parsed.
    try
    {
        Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
        request.setHost("localhost");
        Poco::Net::HTTPNTLMCredentials negotiate;
        negotiate.setUsername(
            std::string(reinterpret_cast<const char*>(data), size));
        negotiate.setPassword("p");
        negotiate.authenticate(request, std::string());
    }
    catch (const std::exception&)
    {
    }

    // Construct a Type-2 challenge for the direct authentication-parameter
    // overload. Descriptor lengths, offsets and the nonmandatory flag bits
    // come directly from the input; no descriptor is made artificially safe.
    std::vector<unsigned char> challenge(48, 0);
    challenge[0] = 'N'; challenge[1] = 'T'; challenge[2] = 'L';
    challenge[3] = 'M'; challenge[4] = 'S'; challenge[5] = 'S';
    challenge[6] = 'P';
    challenge[8] = 2;

    for (std::size_t i = 0; i < 8; ++i)
        challenge[12 + i] = data[i];

    const uint32_t flags =
        (uint32_t(data[8]) |
         (uint32_t(data[9]) << 8) |
         (uint32_t(data[10]) << 16) |
         (uint32_t(data[11]) << 24)) |
        0x00080004u; // Negotiate target and NTLMv2 key.
    for (std::size_t i = 0; i < 4; ++i)
        challenge[20 + i] = static_cast<unsigned char>(flags >> (8 * i));

    for (std::size_t i = 0; i < 16; ++i)
        challenge[24 + i] = data[12 + i];
    for (std::size_t i = 0; i < 8; ++i)
        challenge[40 + i] = data[28 + i];
    challenge.insert(challenge.end(), data, data + size);

    try
    {
        Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
        request.setHost("localhost");
        Poco::Net::HTTPNTLMCredentials direct;
        direct.setUsername("u");
        direct.setPassword("p");
        direct.authenticate(request, encodeToken(challenge));
    }
    catch (const std::exception&)
    {
    }

    // Preserve the reference target's exact raw-byte-to-response mapping for
    // the recorded seed, but enter NTLM through the direct token overload.
    try
    {
        Poco::MemoryInputStream stream(
            reinterpret_cast<const char*>(data), size);
        Poco::Net::HTTPResponse response;
        response.read(stream);

        const auto header = response.find("WWW-Authenticate");
        if (header != response.end() &&
            header->second.compare(0, 5, "NTLM ") == 0)
        {
            Poco::Net::HTTPRequest request(
                Poco::Net::HTTPRequest::HTTP_GET, "/");
            request.setHost(response.get(Poco::Net::HTTPRequest::HOST));

            Poco::Net::HTTPNTLMCredentials direct;
            direct.setUsername("u");
            direct.setPassword("p");
            direct.authenticate(request, header->second.substr(5));
        }
    }
    catch (const std::exception&)
    {
    }

    return 0;
}