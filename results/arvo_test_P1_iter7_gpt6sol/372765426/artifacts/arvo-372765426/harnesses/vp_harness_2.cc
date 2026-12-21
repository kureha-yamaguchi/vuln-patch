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

std::string extractNTLM(const std::string& text)
{
    const std::size_t pos = text.find("NTLM ");
    if (pos == std::string::npos) return {};

    const std::size_t begin = pos + 5;
    std::size_t end = begin;
    while (end < text.size())
    {
        const char c = text[end];
        if (!((c >= 'A' && c <= 'Z') ||
              (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') ||
              c == '+' || c == '/' || c == '='))
            break;
        ++end;
    }
    return text.substr(begin, end - begin);
}

int base64Digit(char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

// Decode only to carry the seed's descriptor bytes into the constructed
// SMTP variant. NTLM parsing itself is always performed by Poco.
std::vector<unsigned char> decodeSeed(const std::string& encoded)
{
    std::vector<unsigned char> result;
    unsigned value = 0;
    int bits = 0;
    for (char c : encoded)
    {
        const int digit = base64Digit(c);
        if (digit < 0) break;
        value = (value << 6) | static_cast<unsigned>(digit);
        bits += 6;
        if (bits >= 8)
        {
            bits -= 8;
            result.push_back(static_cast<unsigned char>(value >> bits));
            value &= (1u << bits) - 1;
        }
    }
    return result;
}

std::string encodeBase64(const std::vector<unsigned char>& bytes)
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

bool sendReply(int fd, const std::string& reply)
{
    std::size_t sent = 0;
    while (sent < reply.size())
    {
        const ssize_t n = ::send(fd, reply.data() + sent,
                                 reply.size() - sent, MSG_NOSIGNAL);
        if (n <= 0) return false;
        sent += static_cast<std::size_t>(n);
    }
    return true;
}

bool readLine(int fd, std::string& line)
{
    line.clear();
    while (line.size() < 8192)
    {
        char c;
        if (::recv(fd, &c, 1, 0) != 1) return false;
        if (c == '\n') return true;
        if (c != '\r') line += c;
    }
    return false;
}

void serveSMTP(int listener, const std::string& challenge)
{
    const int peer = ::accept(listener, nullptr, nullptr);
    if (peer < 0) return;

    const timeval timeout = {0, 200000};
    ::setsockopt(peer, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    ::setsockopt(peer, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

    if (sendReply(peer, "220 localhost ESMTP\r\n"))
    {
        int stage = 0;
        std::string line;
        for (int commands = 0; commands < 8 && readLine(peer, line); ++commands)
        {
            if (line.compare(0, 4, "EHLO") == 0 ||
                line.compare(0, 4, "HELO") == 0)
            {
                if (!sendReply(peer, "250-localhost\r\n250 AUTH NTLM\r\n"))
                    break;
            }
            else if (line.compare(0, 9, "AUTH NTLM") == 0)
            {
                // Accommodate both a separate negotiate token and an
                // initial response on the AUTH command.
                if (line.size() > 10)
                {
                    if (!sendReply(peer, "334 " + challenge + "\r\n"))
                        break;
                    stage = 2;
                }
                else
                {
                    if (!sendReply(peer, "334 \r\n")) break;
                    stage = 1;
                }
            }
            else if (stage == 1)
            {
                if (!sendReply(peer, "334 " + challenge + "\r\n")) break;
                stage = 2;
            }
            else if (stage == 2)
            {
                sendReply(peer, "235 2.7.0 Authentication successful\r\n");
                break;
            }
            else if (!sendReply(peer, "500 Unexpected command\r\n"))
            {
                break;
            }
        }
    }
    ::close(peer);
}

template <int N> struct Priority : Priority<N - 1> {};
template <> struct Priority<0> {};

template <class Session>
auto loginNTLM(Session& session, Priority<4>)
    -> decltype(session.login("localhost", "user", "password",
                              Session::AUTH_NTLM), void())
{
    session.login("localhost", "user", "password", Session::AUTH_NTLM);
}

template <class Session>
auto loginNTLM(Session& session, Priority<3>)
    -> decltype(session.login("localhost", Session::AUTH_NTLM,
                              "user", "password"), void())
{
    session.login("localhost", Session::AUTH_NTLM, "user", "password");
}

template <class Session>
auto loginNTLM(Session& session, Priority<2>)
    -> decltype(session.login(Session::AUTH_NTLM, "user", "password"), void())
{
    session.login(Session::AUTH_NTLM, "user", "password");
}

template <class Session>
auto loginNTLM(Session& session, Priority<1>)
    -> decltype(session.login(Session::AUTH_NTLM, "localhost",
                              "user", "password"), void())
{
    session.login(Session::AUTH_NTLM, "localhost", "user", "password");
}

template <class Session>
auto loginNTLM(Session& session, Priority<0>)
    -> decltype(session.login("user", "password", Session::AUTH_NTLM), void())
{
    session.login("user", "password", Session::AUTH_NTLM);
}

void exerciseSMTP(const std::string& challenge)
{
    const int listener = ::socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0) return;

    sockaddr_in address = {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0;

    if (::bind(listener, reinterpret_cast<sockaddr*>(&address),
               sizeof(address)) != 0 ||
        ::listen(listener, 1) != 0)
    {
        ::close(listener);
        return;
    }

    socklen_t addressSize = sizeof(address);
    if (::getsockname(listener, reinterpret_cast<sockaddr*>(&address),
                      &addressSize) != 0)
    {
        ::close(listener);
        return;
    }

    std::thread server(serveSMTP, listener, challenge);
    try
    {
        Poco::Net::SMTPClientSession session(
            "127.0.0.1", ntohs(address.sin_port));
        session.open();
        loginNTLM(session, Priority<4>{});
    }
    catch (const std::exception&)
    {
    }

    ::shutdown(listener, SHUT_RDWR);
    server.join();
    ::close(listener);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size == 0 || size > 4096) return 0;

    // Preserve the reference target's byte-for-byte HTTPResponse input.
    std::string raw(reinterpret_cast<const char*>(data), size);
    std::string challenge;
    try
    {
        Poco::MemoryInputStream stream(
            reinterpret_cast<const char*>(data), size);
        Poco::Net::HTTPResponse response;
        response.read(stream);
        challenge = extractNTLM(response.get("WWW-Authenticate", ""));
    }
    catch (const std::exception&)
    {
    }

    // The recorded seed can also contain a malformed HTTP status line.
    // Keep its original Base64 challenge bytes unchanged for SMTP.
    if (challenge.empty()) challenge = extractNTLM(raw);
    if (!challenge.empty()) exerciseSMTP(challenge);

    // Construct a complete Type 2 challenge. The seed's decoded target
    // descriptor, when present, supplies its full, unbounded offset and
    // length; mutations can also control the flags and target-info descriptor.
    const std::vector<unsigned char> decoded = decodeSeed(challenge);
    std::vector<unsigned char> message(48, 0);
    std::memcpy(message.data(), "NTLMSSP", 7);
    message[8] = 2;

    for (std::size_t i = 0; i < 8; ++i)
        message[12 + i] = decoded.size() >= 20
            ? decoded[12 + i] : data[(i + 4) % size];

    for (std::size_t i = 0; i < 4; ++i)
        message[20 + i] = decoded.size() >= 24
            ? decoded[20 + i] : data[i % size];
    message[20] |= 0x01; // Negotiate Unicode.
    message[22] |= 0x08; // Negotiate NTLMv2.

    for (std::size_t i = 0; i < 8; ++i)
        message[24 + i] = data[(20 + i) % size];

    if (decoded.size() >= 48)
        for (std::size_t i = 0; i < 8; ++i)
            message[40 + i] = decoded[40 + i];

    message.insert(message.end(), data, data + size);
    exerciseSMTP(encodeBase64(message));
    return 0;
}