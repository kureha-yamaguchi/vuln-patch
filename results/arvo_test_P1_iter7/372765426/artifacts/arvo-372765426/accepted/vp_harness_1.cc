#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sstream>

#include "Poco/MemoryStream.h"
#include "Poco/Net/EscapeHTMLStream.h"
#include "Poco/Net/HTMLForm.h"
#include "Poco/Net/HTTPCredentials.h"
#include "Poco/Net/HTTPRequest.h"
#include "Poco/Net/HTTPResponse.h"
#include "Poco/Net/OAuth10Credentials.h"
#include "Poco/Net/OAuth20Credentials.h"
#include "Poco/NullStream.h"

#include <fuzzer/FuzzedDataProvider.h>

using namespace Poco;

// Minimal base64 encoder (no padding issues) so the harness can emit a
// valid NTLM type-2 challenge that Poco::Net::NTLMCredentials::fromBase64
// will decode back into the exact bytes we constructed.
static std::string b64encode(const std::string& in)
{
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    size_t i = 0;
    const unsigned char* p = reinterpret_cast<const unsigned char*>(in.data());
    size_t n = in.size();
    while (i + 3 <= n)
    {
        unsigned v = (p[i] << 16) | (p[i + 1] << 8) | p[i + 2];
        out.push_back(tbl[(v >> 18) & 0x3f]);
        out.push_back(tbl[(v >> 12) & 0x3f]);
        out.push_back(tbl[(v >> 6) & 0x3f]);
        out.push_back(tbl[v & 0x3f]);
        i += 3;
    }
    if (n - i == 1)
    {
        unsigned v = p[i] << 16;
        out.push_back(tbl[(v >> 18) & 0x3f]);
        out.push_back(tbl[(v >> 12) & 0x3f]);
        out.push_back('=');
        out.push_back('=');
    }
    else if (n - i == 2)
    {
        unsigned v = (p[i] << 16) | (p[i + 1] << 8);
        out.push_back(tbl[(v >> 18) & 0x3f]);
        out.push_back(tbl[(v >> 12) & 0x3f]);
        out.push_back(tbl[(v >> 6) & 0x3f]);
        out.push_back('=');
    }
    return out;
}

static void le16(std::string& s, uint16_t v)
{
    s.push_back((char)(v & 0xff));
    s.push_back((char)((v >> 8) & 0xff));
}
static void le32(std::string& s, uint32_t v)
{
    s.push_back((char)(v & 0xff));
    s.push_back((char)((v >> 8) & 0xff));
    s.push_back((char)((v >> 16) & 0xff));
    s.push_back((char)((v >> 24) & 0xff));
}

template <class F>
static void catchExceptions(const F& func)
{
    try { func(); } catch (const std::exception&) {}
}

// NTLM flags (as used by Poco::Net::NTLMCredentials).
static const uint32_t NTLM_FLAG_NEGOTIATE_UNICODE   = 0x00000001;
static const uint32_t NTLM_FLAG_NEGOTIATE_TARGET    = 0x00000004;
static const uint32_t NTLM_FLAG_NEGOTIATE_NTLM2_KEY = 0x00080000;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    NullOutputStream null;

    // ---- Route A: anchor on the recorded PoC exactly as the reference
    // harness mapped it. The PoC is a full HTTP response whose
    // WWW-Authenticate: NTLM <base64> header drives parseChallengeMessage.
    catchExceptions([&] {
        MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
        Net::HTTPResponse response;
        response.read(stream);

        Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
        request.setHost(response.get(Net::HTTPRequest::HOST, "example"));

        Net::HTTPCredentials creds("user", "pass");
        creds.authenticate(request, response);
        creds.proxyAuthenticate(request, response);
    });

    // ---- Route B: build the NTLM type-2 challenge container ourselves so
    // the fuzzer directly owns the BufferDesc offset/length fields that are
    // the root cause (parseChallengeMessage only checks offset+length>size,
    // which overflows). We exercise both the NEGOTIATE_TARGET (targetInfo)
    // branch H1 and the UNICODE decode branch that reaches queryConvert.
    //
    // We synthesise a full HTTP response wrapping our crafted challenge and
    // feed it through the SAME public HTTPCredentials::authenticate path that
    // SMTP's loginUsingNTLM shares (both funnel into parseChallengeMessage).
    if (size >= 20)
    {
        FuzzedDataProvider fdp(data, size);

        // Attacker-controlled descriptor fields — give libFuzzer the full
        // range; do NOT clamp to safe values.
        uint16_t targetLen    = fdp.ConsumeIntegral<uint16_t>();
        uint16_t targetMax    = fdp.ConsumeIntegral<uint16_t>();
        uint32_t targetOff    = fdp.ConsumeIntegral<uint32_t>();
        uint16_t tiLen        = fdp.ConsumeIntegral<uint16_t>();
        uint16_t tiMax        = fdp.ConsumeIntegral<uint16_t>();
        uint32_t tiOff        = fdp.ConsumeIntegral<uint32_t>();
        uint32_t flags        = fdp.ConsumeIntegral<uint32_t>();

        // The remaining bytes are the challenge body/payload region.
        std::string payload = fdp.ConsumeRemainingBytesAsString();

        // Force the UNICODE decode path (reaches UTF16Encoding::queryConvert)
        // and NTLM2_KEY so createNTLMMessage proceeds into response gen (H4).
        // Keep NEGOTIATE_TARGET under fuzzer control via the low bit of flags
        // so both the target-only (PoC) and targetInfo (H1) branches are hit.
        flags |= NTLM_FLAG_NEGOTIATE_UNICODE | NTLM_FLAG_NEGOTIATE_NTLM2_KEY;

        std::string msg;
        msg.append("NTLMSSP", 7);     // 7-byte signature
        msg.push_back('\0');          // zero
        le32(msg, 0x00000002);        // NTLM_MESSAGE_TYPE_CHALLENGE

        // target BufferDesc: len, maxlen, offset (attacker controlled)
        le16(msg, targetLen);
        le16(msg, targetMax);
        le32(msg, targetOff);

        le32(msg, flags);             // flags

        // 8-byte server challenge
        for (int i = 0; i < 8; ++i) msg.push_back((char)(i + 1));

        if (flags & NTLM_FLAG_NEGOTIATE_TARGET)
        {
            // 8-byte reserved context when NEGOTIATE_TARGET is set
            for (int i = 0; i < 8; ++i) msg.push_back('\0');
            // targetInfo BufferDesc (attacker controlled) -> H1
            le16(msg, tiLen);
            le16(msg, tiMax);
            le32(msg, tiOff);
        }

        // Append the fuzzer-owned payload as the body region. The descriptors
        // may legitimately point into, at the edge of, or past this region.
        msg.append(payload);

        std::string b64 = b64encode(msg);

        std::string resp =
            "HTTP/1.1 401 Unauthorized\r\n"
            "Host: example\r\n"
            "WWW-Authenticate: NTLM " + b64 + "\r\n"
            "\r\n";

        catchExceptions([&] {
            MemoryInputStream stream(resp.data(), resp.size());
            Net::HTTPResponse response;
            response.read(stream);

            Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
            request.setHost("example");

            Net::HTTPCredentials creds("DOMAIN\\user", "password");
            creds.authenticate(request, response);
        });
    }

    return 0;
}