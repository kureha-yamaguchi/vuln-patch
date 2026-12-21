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
#include <vector>

namespace {

void append16(std::vector<unsigned char>& out, uint16_t value)
{
    out.push_back(static_cast<unsigned char>(value));
    out.push_back(static_cast<unsigned char>(value >> 8));
}

void append32(std::vector<unsigned char>& out, uint32_t value)
{
    for (unsigned shift = 0; shift < 32; shift += 8)
        out.push_back(static_cast<unsigned char>(value >> shift));
}

std::string base64(const std::vector<unsigned char>& bytes)
{
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string result;
    result.reserve(((bytes.size() + 2) / 3) * 4);

    for (std::size_t i = 0; i < bytes.size(); i += 3)
    {
        const uint32_t value = (uint32_t(bytes[i]) << 16) |
            (i + 1 < bytes.size() ? uint32_t(bytes[i + 1]) << 8 : 0) |
            (i + 2 < bytes.size() ? uint32_t(bytes[i + 2]) : 0);
        result.push_back(alphabet[(value >> 18) & 63]);
        result.push_back(alphabet[(value >> 12) & 63]);
        result.push_back(i + 1 < bytes.size() ? alphabet[(value >> 6) & 63] : '=');
        result.push_back(i + 2 < bytes.size() ? alphabet[value & 63] : '=');
    }
    return result;
}

std::vector<unsigned char> challenge(const uint8_t* data, std::size_t size,
                                     bool unicodeTarget)
{
    std::vector<unsigned char> out = {
        'N', 'T', 'L', 'M', 'S', 'S', 'P', 0
    };
    append32(out, 2);

    // Both descriptors below refer to the 48-byte Type-2 header.
    append16(out, unicodeTarget ? 2 : 0);
    append16(out, unicodeTarget ? 2 : 0);
    append32(out, 48);

    // NEGOTIATE_TARGET | NTLM2_KEY, plus UNICODE for the first route.
    append32(out, unicodeTarget ? 0x00080005u : 0x00080004u);
    for (std::size_t i = 0; i < 8; ++i)
        out.push_back(i < size ? data[i] : 0);
    out.insert(out.end(), 8, 0); // Reserved bytes.

    if (unicodeTarget)
    {
        // An in-bounds target exercises the Unicode decoding route first.
        append16(out, 2);
        append16(out, 2);
        append32(out, 50);
        out.push_back(data[0]);
        out.push_back(data[1]);
        out.push_back(data[2]);
        out.push_back(data[3]);
    }
    else
    {
        // Keep the entire fuzz-controlled offset and length range, including
        // values whose 32-bit sum wraps.
        const uint32_t offset = uint32_t(data[0]) |
            (uint32_t(data[1]) << 8) |
            (uint32_t(data[2]) << 16) |
            (uint32_t(data[3]) << 24);
        const uint16_t length = uint16_t(data[4]) |
            (uint16_t(data[5]) << 8);
        append16(out, length);
        append16(out, length);
        append32(out, offset);
        out.insert(out.end(), data + 6, data + size);
    }
    return out;
}

void authenticateChallenge(const std::vector<unsigned char>& bytes)
{
    const std::string responseText =
        "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM " +
        base64(bytes) + "\r\n\r\n";
    Poco::MemoryInputStream stream(responseText.data(), responseText.size());
    Poco::Net::HTTPResponse response;
    response.read(stream);

    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    Poco::Net::HTTPCredentials credentials;
    credentials.authenticate(request, response);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size > 8192) return 0;

    if (size >= 6)
    {
        // Exercise a distinct, input-dependent target-decoding path before
        // probing the target-info descriptor.
        try {
            authenticateChallenge(challenge(data, size, true));
        } catch (const std::exception&) {
        }

        try {
            authenticateChallenge(challenge(data, size, false));
        } catch (const std::exception&) {
        }
    }

    // Preserve the reference harness's unmodified bytes-to-response mapping
    // so its recorded PoC remains an anchor.
    try {
        Poco::MemoryInputStream stream(
            reinterpret_cast<const char*>(data), size);
        Poco::Net::HTTPResponse response;
        response.read(stream);

        Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
        request.setHost(response.get(Poco::Net::HTTPRequest::HOST));

        Poco::Net::HTTPCredentials credentials;
        credentials.authenticate(request, response);
    } catch (const std::exception&) {
    }

    return 0;
}