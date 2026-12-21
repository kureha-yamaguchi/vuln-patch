#include "Poco/MemoryStream.h"
#include "Poco/Net/EscapeHTMLStream.h"
#include "Poco/Net/HTMLForm.h"
#include "Poco/Net/HTTPCredentials.h"
#include "Poco/Net/HTTPRequest.h"
#include "Poco/Net/HTTPResponse.h"
#include "Poco/Net/OAuth10Credentials.h"
#include "Poco/Net/OAuth20Credentials.h"
#include "Poco/NullStream.h"

#include "Poco/Net/NTLMCredentials.h"
#include "Poco/Net/SMTPClientSession.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <string>
#include <thread>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

namespace {

template <int N> struct Priority : Priority<N - 1> {};
template <> struct Priority<0> {};

template <class Session>
auto loginNTLM(Session& session, Priority<2>)
    -> decltype(session.login(Session::AUTH_NTLM, "user", "password"), void())
{
    session.login(Session::AUTH_NTLM, "user", "password");
}

template <class Session>
auto loginNTLM(Session& session, Priority<1>)
    -> decltype(session.login("user", "password", Session::AUTH_NTLM), void())
{
    session.login("user", "password", Session::AUTH_NTLM);
}

template <class Session>
auto loginNTLM(Session& session, Priority<0>)
    -> decltype(session.login("localhost", "user", "password",
                              Session::AUTH_NTLM), void())
{
    session.login("localhost", "user", "password", Session::AUTH_NTLM);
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
    char c;
    while (line.size() < 8192)
    {
        if (::recv(fd, &c, 1, 0) != 1) return false;
        if (c == '\n') return true;
        if (c != '\r') line.push_back(c);
    }
    return false;
}

void serveSMTP(int listener, std::string challenge)
{
    fd_set readers;
    FD_ZERO(&readers);
    FD_SET(listener, &readers);
    timeval wait = {1, 0};
    if (::select(listener + 1, &readers, nullptr, nullptr, &wait) <= 0)
        return;

    int peer = ::accept(listener, nullptr, nullptr);
    if (peer < 0) return;

    timeval timeout = {1, 0};
    ::setsockopt(peer, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    ::setsockopt(peer, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

    if (sendLine(peer, "220 fuzz SMTP\r\n"))
    {
        std::string line;
        bool awaitingNegotiate = false;
        bool awaitingAuthenticate = false;

        for (int step = 0; step < 10 && readLine(peer, line); ++step)
        {
            if (line.compare(0, 4, "EHLO") == 0 ||
                line.compare(0, 4, "HELO") == 0)
            {
                if (!sendLine(peer, "250-fuzz\r\n250 AUTH NTLM\r\n"))
                    break;
            }
            else if (line.compare(0, 9, "AUTH NTLM") == 0)
            {
                // Some clients put the negotiate message on the AUTH line.
                if (line.size() > 10)
                {
                    awaitingAuthenticate = true;
                    if (!sendLine(peer, "334 " + challenge + "\r\n")) break;
                }
                else
                {
                    awaitingNegotiate = true;
                    if (!sendLine(peer, "334 \r\n")) break;
                }
            }
            else if (awaitingNegotiate)
            {
                awaitingNegotiate = false;
                awaitingAuthenticate = true;
                if (!sendLine(peer, "334 " + challenge + "\r\n")) break;
            }
            else if (awaitingAuthenticate)
            {
                awaitingAuthenticate = false;
                if (!sendLine(peer, "235 authenticated\r\n")) break;
            }
            else if (line.compare(0, 4, "QUIT") == 0)
            {
                sendLine(peer, "221 bye\r\n");
                break;
            }
            else if (!sendLine(peer, "500 unexpected command\r\n"))
                break;
        }
    }

    ::close(peer);
}

std::vector<unsigned char> challengeBytes(const uint8_t* data,
                                          std::size_t size)
{
    // Preserve the reference target's input mapping, including the unusual
    // response syntax of the recorded seed.
    try
    {
        Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data),
                                       size);
        Poco::Net::HTTPResponse response;
        response.read(stream);
        std::string header = response.get("WWW-Authenticate", "");
        std::size_t start = header.find("NTLM ");
        if (start != std::string::npos)
        {
            start += 5;
            std::size_t end = header.find_first_of(" \t\r\n", start);
            std::vector<unsigned char> decoded =
                Poco::Net::NTLMCredentials::fromBase64(
                    header.substr(start, end - start));
            if (!decoded.empty()) return decoded;
        }
    }
    catch (const std::exception&)
    {
    }

    return std::vector<unsigned char>(data, data + size);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size == 0 || size > 4096) return 0;

    std::vector<unsigned char> fields = challengeBytes(data, size);
    if (fields.empty()) return 0;

    // Exercise a separate NTLM-to-UTF-16 entry point before parsing the
    // challenge. Its result also supplies the scripted challenge nonce.
    std::vector<unsigned char> passwordHash;
    try
    {
        passwordHash = Poco::Net::NTLMCredentials::createPasswordHash(
            std::string(reinterpret_cast<const char*>(data), size));
    }
    catch (const std::exception&)
    {
    }

    // Construct a complete Type 2 message. In the recorded seed, decoded
    // bytes 12..19 contain length 0x10 and offset 0xffffffff; retaining them
    // makes the SMTP route test the overflowing descriptor immediately.
    std::vector<unsigned char> message(48, 0);
    const unsigned char signature[] = {'N', 'T', 'L', 'M', 'S', 'S', 'P', 0};
    std::copy(signature, signature + 8, message.begin());
    message[8] = 2;

    for (std::size_t i = 0; i < 8; ++i)
    {
        std::size_t source = fields.size() >= 20 ? 12 + i : i % fields.size();
        message[12 + i] = fields[source];
    }

    // Supply missing flag bytes for the short recorded challenge, without
    // restricting any flag bytes that the fuzzer does provide.
    message[20] = 0x01; // Unicode
    message[22] = 0x08; // NTLM2 key
    for (std::size_t i = 0; i < 4 && 20 + i < fields.size(); ++i)
        message[20 + i] = fields[20 + i];

    for (std::size_t i = 0; i < 8 && i < passwordHash.size(); ++i)
        message[24 + i] = passwordHash[i];

    // When present, retain the separate target-info descriptor as another
    // unrestricted offset/length pair.
    for (std::size_t i = 0; i < 8 && 40 + i < fields.size(); ++i)
        message[40 + i] = fields[40 + i];

    message.insert(message.end(), fields.begin(), fields.end());

    std::string encoded;
    try
    {
        encoded = Poco::Net::NTLMCredentials::toBase64(message);
    }
    catch (const std::exception&)
    {
        return 0;
    }

    int listener = ::socket(AF_INET, SOCK_STREAM, 0);
    if (listener >= 0)
    {
        sockaddr_in address = {};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        address.sin_port = 0;

        if (::bind(listener, reinterpret_cast<sockaddr*>(&address),
                   sizeof(address)) == 0 &&
            ::listen(listener, 1) == 0)
        {
            socklen_t addressLength = sizeof(address);
            if (::getsockname(listener, reinterpret_cast<sockaddr*>(&address),
                              &addressLength) == 0)
            {
                std::thread server(serveSMTP, listener, encoded);
                try
                {
                    Poco::Net::SMTPClientSession session(
                        "127.0.0.1", ntohs(address.sin_port));
                    session.open();
                    loginNTLM(session, Priority<2>());
                    session.close();
                }
                catch (const std::exception&)
                {
                }
                server.join();
            }
        }
        ::close(listener);
    }

    // Keep the reference harness's unmodified bytes-to-HTTP-API mapping as
    // the anchor, after the distinct SMTP and password-hash routes.
    try
    {
        Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data),
                                       size);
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