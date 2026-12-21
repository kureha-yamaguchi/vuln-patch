#include "Poco/MemoryStream.h"
#include "Poco/Net/EscapeHTMLStream.h"
#include "Poco/Net/HTMLForm.h"
#include "Poco/Net/HTTPCredentials.h"
#include "Poco/Net/HTTPRequest.h"
#include "Poco/Net/HTTPResponse.h"
#include "Poco/Net/OAuth10Credentials.h"
#include "Poco/Net/OAuth20Credentials.h"
#include "Poco/NullStream.h"

#include "Poco/Net/SMTPClientSession.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <string>
#include <thread>
#include <vector>

namespace {

void put16(std::vector<unsigned char>& bytes, std::size_t at, unsigned value)
{
    bytes[at] = static_cast<unsigned char>(value);
    bytes[at + 1] = static_cast<unsigned char>(value >> 8);
}

void put32(std::vector<unsigned char>& bytes, std::size_t at, uint32_t value)
{
    for (unsigned i = 0; i != 4; ++i)
        bytes[at + i] = static_cast<unsigned char>(value >> (8 * i));
}

uint32_t fuzz32(const uint8_t* data, std::size_t at)
{
    uint32_t value = 0;
    for (unsigned i = 0; i != 4; ++i)
        value |= uint32_t(data[at + i]) << (8 * i);
    return value;
}

// Encodes only the scripted peer's binary protocol fixture; the NTLM
// challenge is parsed by Poco, not by this harness.
std::string encodeBase64(const std::vector<unsigned char>& bytes)
{
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((bytes.size() + 2) / 3) * 4);
    for (std::size_t i = 0; i < bytes.size(); i += 3)
    {
        unsigned value = unsigned(bytes[i]) << 16;
        if (i + 1 < bytes.size()) value |= unsigned(bytes[i + 1]) << 8;
        if (i + 2 < bytes.size()) value |= bytes[i + 2];
        out += alphabet[(value >> 18) & 63];
        out += alphabet[(value >> 12) & 63];
        out += i + 1 < bytes.size() ? alphabet[(value >> 6) & 63] : '=';
        out += i + 2 < bytes.size() ? alphabet[value & 63] : '=';
    }
    return out;
}

std::vector<unsigned char> challengeFixture(const uint8_t* data,
                                             std::size_t size, bool valid)
{
    // Type 2, with a target descriptor, Unicode and NTLMv2 negotiation.
    // The valid form takes the SMTP client through authentication-message
    // generation before it is offered the independently fuzzed challenge.
    std::vector<unsigned char> bytes(50, 0);
    const char magic[] = "NTLMSSP";
    std::memcpy(bytes.data(), magic, 7);
    put32(bytes, 8, 2);

    const unsigned length = valid ? 2 : (unsigned(data[0]) | unsigned(data[1]) << 8);
    const uint32_t offset = valid ? 48 : fuzz32(data, size - 4);
    put16(bytes, 12, length);
    put16(bytes, 14, length);
    put32(bytes, 16, offset);

    const uint32_t flags = valid ? 0x00080005u
                                 : (fuzz32(data, 2) | 0x00080005u);
    put32(bytes, 20, flags);
    for (unsigned i = 0; i != 8; ++i)
        bytes[24 + i] = data[i % size];

    // The negotiated-target layout includes a zero-length target-info
    // descriptor. Its offset and length remain fuzzable in the second form.
    if (valid)
    {
        put32(bytes, 44, 48);
    }
    else
    {
        put16(bytes, 40, unsigned(data[6]) | unsigned(data[7]) << 8);
        put16(bytes, 42, unsigned(data[8]) | unsigned(data[9]) << 8);
        put32(bytes, 44, fuzz32(data, size - 8));
    }
    bytes[48] = data[0];
    bytes[49] = data[1];
    return bytes;
}

bool sendLine(int fd, const std::string& line)
{
    std::size_t sent = 0;
    while (sent < line.size())
    {
        ssize_t n = ::send(fd, line.data() + sent, line.size() - sent,
                           MSG_NOSIGNAL);
        if (n <= 0) return false;
        sent += static_cast<std::size_t>(n);
    }
    return true;
}

bool readLine(int fd, std::string& line)
{
    line.clear();
    for (unsigned i = 0; i != 8192; ++i)
    {
        char ch;
        if (::recv(fd, &ch, 1, 0) != 1) return false;
        if (ch == '\n') return true;
        if (ch != '\r') line += ch;
    }
    return false;
}

void serveConnection(int fd, const std::string& challenge)
{
    timeval timeout = {0, 250000};
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

    if (!sendLine(fd, "220 localhost ESMTP\r\n")) return;

    std::string line;
    bool awaitingNegotiate = false;
    bool awaitingAuthenticate = false;
    while (readLine(fd, line))
    {
        if (line.compare(0, 4, "EHLO") == 0 ||
            line.compare(0, 4, "HELO") == 0)
        {
            if (!sendLine(fd, "250-localhost\r\n250 AUTH NTLM\r\n")) break;
        }
        else if (line.compare(0, 9, "AUTH NTLM") == 0)
        {
            if (line.size() == 9)
            {
                awaitingNegotiate = true;
                if (!sendLine(fd, "334 \r\n")) break;
            }
            else
            {
                awaitingAuthenticate = true;
                if (!sendLine(fd, "334 " + challenge + "\r\n")) break;
            }
        }
        else if (awaitingNegotiate)
        {
            awaitingNegotiate = false;
            awaitingAuthenticate = true;
            if (!sendLine(fd, "334 " + challenge + "\r\n")) break;
        }
        else if (awaitingAuthenticate)
        {
            awaitingAuthenticate = false;
            if (!sendLine(fd, "235 2.7.0 Authentication successful\r\n")) break;
        }
        else if (line == "QUIT")
        {
            sendLine(fd, "221 Bye\r\n");
            break;
        }
        else if (!sendLine(fd, "500 Unrecognized command\r\n"))
        {
            break;
        }
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 10 || size > 4096) return 0;

    // Preserve the reference target's exact bytes-to-response mapping. In
    // particular, the recorded HTTP PoC's Base64 parameter is not rewritten.
    std::string recordedChallenge;
    try
    {
        Poco::MemoryInputStream input(reinterpret_cast<const char*>(data), size);
        Poco::Net::HTTPResponse response;
        response.read(input);
        Poco::Net::HTTPResponse::ConstIterator it =
            response.find("WWW-Authenticate");
        if (it != response.end() && it->second.compare(0, 5, "NTLM ") == 0)
            recordedChallenge = it->second.substr(5);
    }
    catch (const std::exception&)
    {
    }

    const std::string validChallenge =
        encodeBase64(challengeFixture(data, size, true));
    const std::string fuzzChallenge = recordedChallenge.empty()
        ? encodeBase64(challengeFixture(data, size, false))
        : recordedChallenge;

    int listener = ::socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0) return 0;

    sockaddr_in address = {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0;
    if (::bind(listener, reinterpret_cast<sockaddr*>(&address),
               sizeof(address)) != 0 ||
        ::listen(listener, 2) != 0)
    {
        ::close(listener);
        return 0;
    }

    socklen_t addressSize = sizeof(address);
    if (::getsockname(listener, reinterpret_cast<sockaddr*>(&address),
                      &addressSize) != 0)
    {
        ::close(listener);
        return 0;
    }
    const unsigned short port = ntohs(address.sin_port);

    std::thread peer([listener, validChallenge, fuzzChallenge] {
        const std::string challenges[2] = {validChallenge, fuzzChallenge};
        for (const std::string& challenge : challenges)
        {
            fd_set readable;
            FD_ZERO(&readable);
            FD_SET(listener, &readable);
            timeval wait = {0, 250000};
            if (::select(listener + 1, &readable, nullptr, nullptr, &wait) <= 0)
                break;
            int fd = ::accept(listener, nullptr, nullptr);
            if (fd < 0) break;
            serveConnection(fd, challenge);
            ::close(fd);
        }
    });

    // Complete a legitimate NTLM exchange first. This drives the same
    // fuzz-derived target through Poco's NTLMv2 response construction, a
    // route the malformed recorded challenge cannot reach.
    try
    {
        Poco::Net::SMTPClientSession session("127.0.0.1", port);
        session.login(Poco::Net::SMTPClientSession::AUTH_NTLM, "user", "pass");
    }
    catch (const std::exception&)
    {
    }

    // A fresh SMTP AUTH NTLM exchange delivers the recorded challenge, or a
    // Type 2 fixture whose descriptor lengths, offsets and flags come from
    // unrestricted fuzz bytes.
    try
    {
        Poco::Net::SMTPClientSession session("127.0.0.1", port);
        session.login(Poco::Net::SMTPClientSession::AUTH_NTLM, "user", "pass");
    }
    catch (const std::exception&)
    {
    }

    peer.join();
    ::close(listener);

    // Retain the reference harness's original anchored API call after the
    // SMTP route, using the same raw input stream and request construction.
    try
    {
        Poco::MemoryInputStream input(reinterpret_cast<const char*>(data), size);
        Poco::Net::HTTPResponse response;
        response.read(input);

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