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
#include <cstring>
#include <exception>
#include <string>
#include <vector>

namespace {

void put16(std::vector<unsigned char>& bytes, std::size_t at, uint16_t value)
{
    bytes[at] = static_cast<unsigned char>(value);
    bytes[at + 1] = static_cast<unsigned char>(value >> 8);
}

void put32(std::vector<unsigned char>& bytes, std::size_t at, uint32_t value)
{
    for (unsigned i = 0; i != 4; ++i)
        bytes[at + i] = static_cast<unsigned char>(value >> (8 * i));
}

uint16_t take16(const uint8_t* data)
{
    return uint16_t(data[0]) | (uint16_t(data[1]) << 8);
}

uint32_t take32(const uint8_t* data)
{
    return uint32_t(data[0]) | (uint32_t(data[1]) << 8) |
           (uint32_t(data[2]) << 16) | (uint32_t(data[3]) << 24);
}

std::vector<unsigned char> type2Header(std::size_t size)
{
    std::vector<unsigned char> message(size, 0);
    const unsigned char signature[] = {'N', 'T', 'L', 'M', 'S', 'S', 'P', 0};
    std::memcpy(message.data(), signature, sizeof(signature));
    put32(message, 8, 2);
    return message;
}

template <class F>
void catchExceptions(const F& function)
{
    try {
        function();
    } catch (const std::exception&) {
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 16 || size > 4096) return 0;

    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    request.setHost("localhost");

    Poco::Net::HTTPNTLMCredentials credentials;
    credentials.setUsername("DOMAIN\\user");
    credentials.setPassword("password");
    credentials.setHost("localhost");

    // Exercise the initial, stateful NTLM negotiation before presenting a
    // challenge. This enters formatNegotiateMessage, unlike a challenge-only
    // authentication call.
    catchExceptions([&] {
        credentials.authenticate(request, std::string());
    });

    // First complete a well-formed Type 2 exchange. The target bytes come
    // directly from the fuzz input, while its descriptors stay in bounds.
    // This takes the response-generation path through the NTLMv2 hash and
    // authenticate-message formatter before probing malformed descriptors.
    const std::size_t targetLength = (size < 64 ? size : 64) & ~std::size_t(1);
    std::vector<unsigned char> valid = type2Header(52 + targetLength);
    put16(valid, 12, static_cast<uint16_t>(targetLength));
    put16(valid, 14, static_cast<uint16_t>(targetLength));
    put32(valid, 16, 52);
    put32(valid, 20, 0x00080005U); // Unicode, target, NTLM2 key.
    std::memcpy(valid.data() + 24, data, 8);
    put16(valid, 40, 4);
    put16(valid, 42, 4);
    put32(valid, 44, 48);
    std::memcpy(valid.data() + 52, data, targetLength);

    catchExceptions([&] {
        credentials.authenticate(
            request, Poco::Net::NTLMCredentials::toBase64(valid));
    });

    // Preserve the full fuzz-controlled offset and length ranges in both
    // descriptors. In particular, a 32-bit offset may wrap when the parser
    // adds its length. The fixed header makes these bytes a Type 2 challenge
    // rather than requiring mutations to discover the wire format.
    std::vector<unsigned char> probe = type2Header(52);
    put16(probe, 12, take16(data));
    put16(probe, 14, take16(data));
    put32(probe, 16, take32(data + 2));
    put32(probe, 20, take32(data + 6) | 0x00080005U);
    std::memcpy(probe.data() + 24, data + 8, 8);
    put16(probe, 40, take16(data + 10));
    put16(probe, 42, take16(data + 10));
    put32(probe, 44, take32(data + 12));

    catchExceptions([&] {
        credentials.authenticate(
            request, Poco::Net::NTLMCredentials::toBase64(probe));
    });

    // Keep the reference harness's raw bytes-to-HTTPResponse mapping. Its
    // recorded PoC supplies the NTLM parameter through this parsed header;
    // pass that parameter to the direct challenge API without re-encoding it.
    catchExceptions([&] {
        Poco::MemoryInputStream stream(
            reinterpret_cast<const char*>(data), size);
        Poco::Net::HTTPResponse response;
        response.read(stream);

        for (Poco::Net::HTTPResponse::ConstIterator it =
                 response.find("WWW-Authenticate");
             it != response.end(); ++it) {
            if (it->second.size() >= 5 &&
                it->second.compare(0, 5, "NTLM ") == 0) {
                credentials.authenticate(request, it->second.substr(5));
                break;
            }
        }
    });

    return 0;
}