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

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <exception>
#include <string>
#include <thread>
#include <vector>

namespace {

bool sendReply(int fd, const std::string& reply)
{
    const char* p = reply.data();
    std::size_t remaining = reply.size();
    while (remaining)
    {
        ssize_t n = ::send(fd, p, remaining, MSG_NOSIGNAL);
        if (n <= 0) return false;
        p += n;
        remaining -= static_cast<std::size_t>(n);
    }
    return true;
}

bool readLine(int fd, std::string& line)
{
    line.clear();
    for (std::size_t i = 0; i < 4096; ++i)
    {
        char ch;
        if (::recv(fd, &ch, 1, 0) != 1) return false;
        if (ch == '\n') return true;
        if (ch != '\r') line += ch;
    }
    return false;
}

void serveSMTP(int listener, std::string challenge)
{
    pollfd ready = {listener, POLLIN, 0};
    if (::poll(&ready, 1, 200) <= 0)
    {
        ::close(listener);
        return;
    }

    int peer = ::accept(listener, nullptr, nullptr);
    ::close(listener);
    if (peer < 0) return;

    timeval timeout = {0, 200000};
    ::setsockopt(peer, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

    if (sendReply(peer, "220 localhost ready\r\n"))
    {
        bool awaitingNegotiate = false;
        std::string line;
        for (int i = 0; i < 8 && readLine(peer, line); ++i)
        {
            if (line.compare(0, 5, "EHLO ") == 0 ||
                line.compare(0, 5, "HELO ") == 0)
            {
                if (!sendReply(peer,
                        "250-localhost\r\n250-AUTH NTLM\r\n250 OK\r\n"))
                    break;
            }
            else if (line.compare(0, 9, "AUTH NTLM") == 0)
            {
                if (line.size() == 9)
                {
                    awaitingNegotiate = true;
                    if (!sendReply(peer, "334 \r\n")) break;
                }
                else if (!sendReply(peer, "334 " + challenge + "\r\n"))
                    break;
            }
            else if (awaitingNegotiate)
            {
                awaitingNegotiate = false;
                if (!sendReply(peer, "334 " + challenge + "\r\n"))
                    break;
            }
            else if (line == "QUIT")
            {
                sendReply(peer, "221 bye\r\n");
                break;
            }
            else if (!sendReply(peer, "235 authenticated\r\n"))
                break;
        }
    }
    ::close(peer);
}

void exerciseSMTP(const uint8_t* data, std::size_t size)
{
    // Parse the seed in the same way as the reference target. Its HTTP
    // challenge supplies descriptor bytes for a separate SMTP Type-2 packet.
    Poco::MemoryInputStream input(reinterpret_cast<const char*>(data), size);
    Poco::Net::HTTPResponse response;
    response.read(input);

    std::string header = response.get("WWW-Authenticate");
    std::size_t marker = header.find("NTLM ");
    std::vector<unsigned char> decoded;
    if (marker != std::string::npos)
        decoded = Poco::Net::NTLMCredentials::fromBase64(
            header.substr(marker + 5));

    std::vector<unsigned char> packet(48, 0);
    std::memcpy(packet.data(), "NTLMSSP", 7);
    packet[8] = 2;

    // A safe, empty target descriptor keeps the SMTP variant focused on the
    // independent target-info descriptor. Preserve the seed's descriptor
    // offset and length without narrowing or clamping either field.
    for (std::size_t i = 0; i < 8; ++i)
        packet[40 + i] = decoded.size() >= 20
            ? decoded[12 + i]
            : (i < size ? data[i] : 0);

    for (std::size_t i = 0; i < 4; ++i)
        packet[20 + i] = i < size ? data[i] : 0;
    packet[20] |= 0x04; // NEGOTIATE_TARGET: parse the target-info descriptor.

    packet.insert(packet.end(), data,
                  data + std::min<std::size_t>(size, 192));
    std::string challenge = Poco::Net::NTLMCredentials::toBase64(packet);

    // Exercise negotiation-message formatting on fuzz-derived data before
    // attempting authentication; use its result as the SMTP identity.
    std::string account(reinterpret_cast<const char*>(data),
                        std::min<std::size_t>(size, 48));
    std::string name, domain;
    Poco::Net::NTLMCredentials::splitUsername(account, name, domain);
    Poco::Net::NTLMCredentials::NegotiateMessage negotiate;
    negotiate.domain = Poco::Net::NTLMCredentials::toBase64(
        std::vector<unsigned char>(name.begin(), name.end()));
    std::string smtpUser = Poco::Net::NTLMCredentials::toBase64(
        Poco::Net::NTLMCredentials::formatNegotiateMessage(negotiate));

    int listener = ::socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0) return;

    sockaddr_in address = {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0;
    socklen_t addressLength = sizeof(address);
    if (::bind(listener, reinterpret_cast<sockaddr*>(&address),
               sizeof(address)) != 0 ||
        ::listen(listener, 1) != 0 ||
        ::getsockname(listener, reinterpret_cast<sockaddr*>(&address),
                      &addressLength) != 0)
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
        session.login("localhost", smtpUser, "password",
                      Poco::Net::SMTPClientSession::AUTH_NTLM);
        session.close();
    }
    catch (const std::exception&)
    {
    }
    server.join();
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    try
    {
        exerciseSMTP(data, size);
    }
    catch (const std::exception&)
    {
    }

    // Retain the reference target's exact bytes-to-API mapping and call order
    // for the recorded PoC. This also preserves the original crash as an
    // anchor when the SMTP exchange rejects a particular mutation.
    try
    {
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
    }
    catch (const std::exception&)
    {
    }

    return 0;
}