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

namespace {

// Encode only the container needed to deliver a binary Type-2 challenge
// through the HTTP NTLM API; the library performs all NTLM parsing.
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

template <class F>
void catchExceptions(const F& func)
{
    try
    {
        func();
    }
    catch (const std::exception&)
    {
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 8 || size > 4096) return 0;

    // Negotiate first through the direct HTTP NTLM API. The input supplies
    // the domain, so this exercises splitUsername and formatNegotiateMessage
    // before any challenge can fault.
    Poco::Net::HTTPNTLMCredentials ntlm;
    ntlm.setUsername(
        std::string(reinterpret_cast<const char*>(data), 8) + "\\user");
    ntlm.setPassword("p");

    Poco::Net::HTTPRequest ntlmRequest(Poco::Net::HTTPRequest::HTTP_GET, "/");
    ntlmRequest.setHost("localhost");
    catchExceptions([&] {
        ntlm.authenticate(ntlmRequest, std::string());
    });

    // Type 2: NTLMSSP, challenge type, a two-byte in-bounds UTF-16LE
    // target, and UNICODE | NEGOTIATE_TARGET | NEGOTIATE_NTLM2_KEY.
    std::string challenge(52, '\0');
    challenge.replace(0, 7, "NTLMSSP");
    challenge[8] = 2;
    challenge[12] = 2; // target length
    challenge[14] = 2; // target allocated length
    challenge[16] = 48; // target offset
    challenge[20] = 0x05;
    challenge[22] = 0x08;
    for (std::size_t i = 0; i < 8; ++i)
        challenge[24 + i] = static_cast<char>(data[i]);
    challenge[48] = static_cast<char>(data[6]);
    challenge[49] = static_cast<char>(data[7]);
    challenge[50] = static_cast<char>(data[4]);
    challenge[51] = static_cast<char>(data[5]);

    // First complete the Unicode target-decoding path with an in-bounds
    // target-info descriptor. This runs before the potentially faulting
    // descriptor and uses target and target-info bytes from this input.
    challenge[40] = 2;
    challenge[42] = 2;
    challenge[44] = 50;
    catchExceptions([&] {
        ntlm.authenticate(ntlmRequest, base64(challenge));
    });

    // Leave both fields of the separate target-info range check entirely
    // fuzz-controlled. The target descriptor stays in bounds so that an
    // accepted range reaches targetInfo.assign after Unicode conversion.
    challenge[40] = static_cast<char>(data[0]);
    challenge[41] = static_cast<char>(data[1]);
    challenge[42] = 0;
    challenge[43] = 0;
    for (std::size_t i = 0; i < 4; ++i)
        challenge[44 + i] = static_cast<char>(data[2 + i]);
    catchExceptions([&] {
        ntlm.authenticate(ntlmRequest, base64(challenge));
    });

    // Preserve the reference target's exact bytes-to-response mapping for
    // the recorded PoC. This anchored call follows the new routes above.
    catchExceptions([&] {
        Poco::MemoryInputStream stream(
            reinterpret_cast<const char*>(data), size);
        Poco::Net::HTTPResponse response;
        response.read(stream);

        Poco::Net::HTTPRequest request(
            Poco::Net::HTTPRequest::HTTP_GET, "/");
        request.setHost(response.get(Poco::Net::HTTPRequest::HOST));

        Poco::Net::HTTPCredentials creds;
        creds.authenticate(request, response);
        creds.updateAuthInfo(request);
        creds.proxyAuthenticate(request, response);
        creds.updateProxyAuthInfo(request);
    });

    return 0;
}