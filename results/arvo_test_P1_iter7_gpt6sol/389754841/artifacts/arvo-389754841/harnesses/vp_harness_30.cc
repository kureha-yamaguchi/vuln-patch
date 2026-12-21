#include "Poco/MemoryStream.h"
#include "Poco/Net/EscapeHTMLStream.h"
#include "Poco/Net/HTMLForm.h"
#include "Poco/Net/HTTPCredentials.h"
#include "Poco/Net/HTTPRequest.h"
#include "Poco/Net/HTTPResponse.h"
#include "Poco/Net/OAuth10Credentials.h"
#include "Poco/Net/OAuth20Credentials.h"
#include "Poco/NullStream.h"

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
        const unsigned value =
            (static_cast<unsigned>(bytes[i]) << 16) |
            (i + 1 < bytes.size() ? static_cast<unsigned>(bytes[i + 1]) << 8 : 0) |
            (i + 2 < bytes.size() ? static_cast<unsigned>(bytes[i + 2]) : 0);
        result.push_back(alphabet[(value >> 18) & 63]);
        result.push_back(alphabet[(value >> 12) & 63]);
        result.push_back(i + 1 < bytes.size() ? alphabet[(value >> 6) & 63] : '=');
        result.push_back(i + 2 < bytes.size() ? alphabet[value & 63] : '=');
    }
    return result;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 7 || size > 4096) return 0;

    // First exercise the distinct, empty-parameter NTLM negotiation mode.
    // The fuzz bytes become its domain, reaching negotiation-message formatting
    // before either challenge parser can encounter the recorded crash.
    Poco::Net::HTTPRequest ntlmRequest(Poco::Net::HTTPRequest::HTTP_GET, "/");
    ntlmRequest.setHost("localhost");
    Poco::Net::HTTPNTLMCredentials ntlm;
    const std::size_t usernameSize = std::min<std::size_t>(size, 64);
    ntlm.setUsername(
        std::string(reinterpret_cast<const char*>(data), usernameSize) + "\\user");
    ntlm.setPassword("p");
    try
    {
        ntlm.authenticate(ntlmRequest, std::string());
    }
    catch (const std::exception&)
    {
    }

    // Type-2 challenge: an in-bounds UTF-16LE target and a separately
    // fuzz-controlled target-info descriptor. Preserve all 16 length bits
    // and all 32 offset bits, including values whose sum wraps.
    std::vector<unsigned char> challenge(50, 0);
    const unsigned char signature[] = {'N', 'T', 'L', 'M', 'S', 'S', 'P', 0};
    std::copy(signature, signature + 8, challenge.begin());
    challenge[8] = 2;             // Challenge message.
    challenge[12] = 2;            // Target length.
    challenge[14] = 2;            // Target allocated length.
    challenge[16] = 48;           // In-bounds target offset.
    challenge[20] = 0x05;         // Unicode and negotiate-target.
    challenge[22] = 0x88;         // NTLM2 key and target-info flags.
    for (std::size_t i = 0; i < 8; ++i)
        challenge[24 + i] = data[(7 + i) % size];

    challenge[40] = data[0];      // Target-info length, little endian.
    challenge[41] = data[1];
    challenge[42] = data[0];      // Allocated length.
    challenge[43] = data[1];
    for (std::size_t i = 0; i < 4; ++i)
        challenge[44 + i] = data[2 + i]; // Full-width target-info offset.

    challenge[48] = data[6];      // Valid, in-bounds UTF-16LE target.
    challenge[49] = 0;
    const std::size_t payloadEnd = std::min<std::size_t>(size, 135);
    challenge.insert(challenge.end(), data + 7, data + payloadEnd);

    // Reuse the negotiating credentials for the Unicode challenge. A
    // wrapped target-info range reaches the separate assignment site.
    try
    {
        ntlm.authenticate(ntlmRequest, encodeBase64(challenge));
    }
    catch (const std::exception&)
    {
    }

    // Preserve the reference harness's exact bytes-to-response mapping for
    // the recorded PoC; do not encode or modify its original input.
    try
    {
        Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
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