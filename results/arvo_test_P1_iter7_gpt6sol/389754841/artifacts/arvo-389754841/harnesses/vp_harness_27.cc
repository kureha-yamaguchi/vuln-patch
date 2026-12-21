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
#include "Poco/Net/ServerSocket.h"
#include "Poco/Net/SocketAddress.h"
#include "Poco/Net/StreamSocket.h"
#include "Poco/Timespan.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <string>
#include <thread>
#include <vector>

namespace {

// Accommodate the SMTPClientSession::login argument order in the project build.
template <int N> struct Priority : Priority<N - 1> {};
template <> struct Priority<0> {};

template <class S>
auto loginNTLM(S& session, const std::string& host,
               const std::string& user, const std::string& password,
               Priority<2>)
    -> decltype(session.login(host, user, password, S::AUTH_NTLM), void())
{
    session.login(host, user, password, S::AUTH_NTLM);
}

template <class S>
auto loginNTLM(S& session, const std::string& host,
               const std::string& user, const std::string& password,
               Priority<1>)
    -> decltype(session.login(host, S::AUTH_NTLM, user, password), void())
{
    session.login(host, S::AUTH_NTLM, user, password);
}

template <class S>
auto loginNTLM(S& session, const std::string&,
               const std::string& user, const std::string& password,
               Priority<0>)
    -> decltype(session.login(user, password, S::AUTH_NTLM), void())
{
    session.login(user, password, S::AUTH_NTLM);
}

void sendAll(Poco::Net::StreamSocket& socket, const std::string& text)
{
    std::size_t sent = 0;
    while (sent < text.size())
    {
        int n = socket.sendBytes(text.data() + sent,
                                 static_cast<int>(text.size() - sent));
        if (n <= 0) return;
        sent += static_cast<std::size_t>(n);
    }
}

bool readLine(Poco::Net::StreamSocket& socket, std::string& line)
{
    line.clear();
    while (line.size() < 2048)
    {
        char ch;
        if (socket.receiveBytes(&ch, 1) != 1) return false;
        line += ch;
        if (ch == '\n') return true;
    }
    return false;
}

void serveChallenge(Poco::Net::ServerSocket& server,
                    const std::string& challenge)
{
    try
    {
        Poco::Net::StreamSocket peer = server.acceptConnection();
        peer.setReceiveTimeout(Poco::Timespan(0, 300000));
        sendAll(peer, "220 localhost ESMTP\r\n");

        std::string line;
        if (!readLine(peer, line)) return;
        sendAll(peer, "250-localhost\r\n250 AUTH NTLM\r\n");

        if (!readLine(peer, line)) return;
        sendAll(peer, "334 " + challenge + "\r\n");

        if (readLine(peer, line))
            sendAll(peer, "235 2.7.0 Authentication successful\r\n");
    }
    catch (const std::exception&)
    {
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size > 8192) return 0;

    // Preserve the reference target's response parsing and, below, its
    // credentials call on the unmodified (data, size) stream.
    try
    {
        Poco::MemoryInputStream stream(
            reinterpret_cast<const char*>(data), size);
        Poco::Net::HTTPResponse response;
        response.read(stream);

        std::string header = response.get("WWW-Authenticate", "");
        std::vector<unsigned char> decoded;
        if (header.size() >= 5 && header.compare(0, 5, "NTLM ") == 0)
            decoded = Poco::Net::NTLMCredentials::fromBase64(
                header.substr(5));

        // Assemble the SMTP Type-2 dialect. Keep the descriptor bytes from
        // the seed's decoded token; mutations can change both descriptors.
        if (decoded.size() >= 20)
        {
            std::vector<unsigned char> challenge(
                56 + std::min<std::size_t>(decoded.size(), 256), 0);
            const unsigned char signature[] = {
                'N', 'T', 'L', 'M', 'S', 'S', 'P', 0, 2, 0, 0, 0
            };
            std::copy(signature, signature + sizeof(signature),
                      challenge.begin());
            std::copy(decoded.begin() + 12, decoded.begin() + 20,
                      challenge.begin() + 12);

            // NEGOTIATE_TARGET and NTLM2_KEY. The former makes the parser
            // inspect the independent target-info descriptor at byte 40.
            challenge[20] = 0x04;
            challenge[22] = 0x08;
            if (decoded.size() > 24)
                std::copy(decoded.begin() + 24,
                          decoded.begin() +
                              std::min<std::size_t>(decoded.size(), 32),
                          challenge.begin() + 24);
            if (size >= 68)
                std::copy(data + 60, data + 68, challenge.begin() + 40);
            std::copy(decoded.begin(),
                      decoded.begin() +
                          std::min<std::size_t>(decoded.size(), 256),
                      challenge.begin() + 56);

            std::string token =
                Poco::Net::NTLMCredentials::toBase64(challenge);

            // Exercise username splitting as part of the credentials
            // supplied to the distinct SMTP authentication entry point.
            std::string user, domain;
            Poco::Net::NTLMCredentials::splitUsername(
                response.get("Host", "user"), user, domain);
            if (user.empty()) user = "user";

            try
            {
                Poco::Net::ServerSocket server(0);
                server.setReceiveTimeout(Poco::Timespan(0, 300000));
                std::thread peer([&] { serveChallenge(server, token); });

                try
                {
                    Poco::Net::SMTPClientSession session(
                        "127.0.0.1", server.address().port());
                    session.open();
                    loginNTLM(session, "localhost", user, "password",
                              Priority<2>{});
                    session.close();
                }
                catch (const std::exception&)
                {
                }

                peer.join();
            }
            catch (const std::exception&)
            {
            }
        }
    }
    catch (const std::exception&)
    {
    }

    // The recorded PoC still reaches the original API with precisely the
    // reference harness's bytes-to-stream mapping.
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