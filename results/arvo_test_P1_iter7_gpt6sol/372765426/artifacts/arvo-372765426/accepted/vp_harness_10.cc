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

void append16(std::vector<unsigned char>& out, std::uint16_t value)
{
    out.push_back(static_cast<unsigned char>(value));
    out.push_back(static_cast<unsigned char>(value >> 8));
}

void append32(std::vector<unsigned char>& out, std::uint32_t value)
{
    append16(out, static_cast<std::uint16_t>(value));
    append16(out, static_cast<std::uint16_t>(value >> 16));
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 12 || size > 4096) return 0;

    // Exercise another NTLM-to-TextConverter route before submitting the
    // challenge. Use its result as the challenge nonce, not as a throwaway call.
    std::vector<unsigned char> negotiate;
    try
    {
        Poco::Net::NTLMCredentials::NegotiateMessage message;
        message.domain.assign(reinterpret_cast<const char*>(data), size);
        negotiate = Poco::Net::NTLMCredentials::formatNegotiateMessage(message);
    }
    catch (const std::exception&)
    {
    }

    // Type 2 NTLMSSP: an in-buffer Unicode target, followed by a target-info
    // descriptor. Its unrestricted 16-bit length and wrapping 32-bit offset
    // make offset + length small while leaving offset outside the buffer.
    const std::uint16_t infoLength =
        static_cast<std::uint16_t>(data[0]) |
        (static_cast<std::uint16_t>(data[1]) << 8);
    const std::uint32_t infoOffset =
        std::uint32_t{0} - infoLength + static_cast<std::uint32_t>(data[2]);

    std::vector<unsigned char> challenge;
    challenge.reserve(50);
    const unsigned char signature[] = {'N', 'T', 'L', 'M', 'S', 'S', 'P', 0};
    challenge.insert(challenge.end(), signature, signature + sizeof(signature));
    append32(challenge, 2);           // Type 2
    append16(challenge, 2);           // Target length
    append16(challenge, 2);           // Target allocated length
    append32(challenge, 48);          // In-buffer target offset
    append32(challenge, 0x00880005);  // Unicode, target, NTLMv2, target info

    for (size_t i = 0; i < 8; ++i)
    {
        challenge.push_back(negotiate.empty()
            ? data[3 + i]
            : negotiate[negotiate.size() - 1 - (i % negotiate.size())]);
    }
    for (int i = 0; i < 8; ++i) challenge.push_back(0); // Reserved
    append16(challenge, infoLength);
    append16(challenge, static_cast<std::uint16_t>(
        static_cast<std::uint16_t>(data[3]) |
        (static_cast<std::uint16_t>(data[4]) << 8)));
    append32(challenge, infoOffset);
    challenge.push_back('A'); // Valid UTF-16LE target, reached before target info
    challenge.push_back(0);

    try
    {
        Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
        Poco::Net::HTTPNTLMCredentials credentials;
        credentials.setUsername("user");
        credentials.setPassword("password");
        credentials.authenticate(
            request, Poco::Net::NTLMCredentials::toBase64(challenge));
    }
    catch (const std::exception&)
    {
    }

    // Preserve the reference target's byte-for-byte HTTP response mapping.
    try
    {
        Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
        Poco::Net::HTTPResponse response;
        response.read(stream);

        Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
        request.setHost(response.get(Poco::Net::HTTPRequest::HOST));

        Poco::Net::HTTPCredentials credentials;
        credentials.authenticate(request, response);
    }
    catch (const std::exception&)
    {
    }

    return 0;
}