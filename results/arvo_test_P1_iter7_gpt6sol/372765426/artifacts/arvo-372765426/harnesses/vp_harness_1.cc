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
#include <mutex>
#include <string>
#include <thread>

namespace {

bool sendAll(int fd, const std::string& text)
{
    std::size_t sent = 0;
    while (sent < text.size())
    {
        ssize_t n = send(fd, text.data() + sent, text.size() - sent, MSG_NOSIGNAL);
        if (n <= 0) return false;
        sent += static_cast<std::size_t>(n);
    }
    return true;
}

bool readLine(int fd, std::string& line)
{
    line.clear();
    char ch;
    while (line.size() < 4096)
    {
        if (recv(fd, &ch, 1, 0) != 1) return false;
        if (ch == '\n') return true;
        line += ch;
    }
    return false;
}

class SMTPPeer
{
public:
    SMTPPeer()
    {
        listener_ = socket(AF_INET, SOCK_STREAM, 0);
        if (listener_ < 0) return;

        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        address.sin_port = 0;

        if (bind(listener_, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0 ||
            listen(listener_, 8) != 0)
        {
            close(listener_);
            listener_ = -1;
            return;
        }

        socklen_t length = sizeof(address);
        if (getsockname(listener_, reinterpret_cast<sockaddr*>(&address), &length) != 0)
        {
            close(listener_);
            listener_ = -1;
            return;
        }

        port_ = ntohs(address.sin_port);
        std::thread([this] { serve(); }).detach();
    }

    bool available() const { return listener_ >= 0; }
    std::uint16_t port() const { return port_; }

    void setChallenge(const std::string& challenge)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        challenge_ = challenge;
    }

private:
    void serve()
    {
        for (;;)
        {
            int client = accept(listener_, nullptr, nullptr);
            if (client < 0) continue;

            std::string challenge;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                challenge = challenge_;
            }

            timeval timeout{};
            timeout.tv_sec = 1;
            setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
            setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

            std::string command;
            if (sendAll(client, "220 localhost SMTP ready\r\n") &&
                readLine(client, command) &&
                sendAll(client, "250 localhost\r\n") &&
                readLine(client, command) &&
                command.compare(0, 9, "AUTH NTLM") == 0)
            {
                // Accept both the one-command and two-command NTLM negotiate forms.
                if (command.find_first_not_of(" \t\r\n", 9) ==
                    std::string::npos)
                {
                    if (!sendAll(client, "334 \r\n") ||
                        !readLine(client, command))
                    {
                        close(client);
                        continue;
                    }
                }

                if (sendAll(client, "334 " + challenge + "\r\n") &&
                    readLine(client, command))
                {
                    sendAll(client, "235 Authentication successful\r\n");
                }
            }

            close(client);
        }
    }

    int listener_ = -1;
    std::uint16_t port_ = 0;
    std::mutex mutex_;
    std::string challenge_;
};

void exerciseSMTP(SMTPPeer& peer, const std::string& challenge)
{
    peer.setChallenge(challenge);
    try
    {
        Poco::Net::SMTPClientSession session("127.0.0.1", peer.port());
        session.open();
        session.login("localhost", "user", "password",
                      Poco::Net::SMTPClientSession::AUTH_NTLM);
    }
    catch (const std::exception&)
    {
    }
}

std::string originalHTTPChallenge(const uint8_t* data, std::size_t size)
{
    try
    {
        // Retain the reference target's exact input-to-HTTPResponse mapping.
        Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
        Poco::Net::HTTPResponse response;
        response.read(stream);

        for (auto it = response.find("WWW-Authenticate");
             it != response.end(); ++it)
        {
            const std::string& header = it->second;
            if (header.compare(0, 5, "NTLM ") != 0) continue;

            std::string token = header.substr(5);
            std::size_t end = token.find_first_of(" \t\r\n");
            if (end != std::string::npos) token.resize(end);
            return token;
        }
    }
    catch (const std::exception&)
    {
    }
    return {};
}

// Encodes only the SMTP wire envelope; NTLM parsing remains entirely in Poco.
std::string base64(const std::string& bytes)
{
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string result;
    result.reserve(((bytes.size() + 2) / 3) * 4);

    for (std::size_t i = 0; i < bytes.size(); i += 3)
    {
        unsigned a = static_cast<unsigned char>(bytes[i]);
        unsigned b = i + 1 < bytes.size()
                         ? static_cast<unsigned char>(bytes[i + 1]) : 0;
        unsigned c = i + 2 < bytes.size()
                         ? static_cast<unsigned char>(bytes[i + 2]) : 0;
        result += alphabet[a >> 2];
        result += alphabet[((a & 3) << 4) | (b >> 4)];
        result += i + 1 < bytes.size()
                      ? alphabet[((b & 15) << 2) | (c >> 6)] : '=';
        result += i + 2 < bytes.size() ? alphabet[c & 63] : '=';
    }
    return result;
}

std::string constructedChallenge(const uint8_t* data, std::size_t size)
{
    // NTLMSSP Type 2: fixed framing, with unconstrained descriptor lengths
    // and offsets taken directly from the fuzz input.
    std::string message(48, '\0');
    std::memcpy(&message[0], "NTLMSSP", 7);
    message[8] = 2;

    message[12] = static_cast<char>(data[4]);  // target length
    message[13] = static_cast<char>(data[5]);
    message[14] = static_cast<char>(data[6]);  // target reserved
    message[15] = static_cast<char>(data[7]);
    for (unsigned i = 0; i < 4; ++i)
        message[16 + i] = static_cast<char>(data[i]); // target offset

    for (unsigned i = 0; i < 4; ++i)
        message[20 + i] = static_cast<char>(data[8 + i]);
    message[20] = static_cast<char>(
        static_cast<unsigned char>(message[20]) | 0x05); // Unicode, target
    message[22] = static_cast<char>(
        static_cast<unsigned char>(message[22]) | 0x08); // NTLMv2 key

    for (unsigned i = 0; i < 8; ++i)
        message[24 + i] = static_cast<char>(data[20 + i]);

    // An empty descriptor permits target-name conversion; the other mode
    // exposes the independently controlled target-info descriptor.
    if (data[27] & 1)
    {
        for (unsigned i = 0; i < 8; ++i)
            message[40 + i] = static_cast<char>(data[12 + i]);
    }

    message.append(reinterpret_cast<const char*>(data + 28), size - 28);
    return base64(message);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 28 || size > 2048) return 0;

    static SMTPPeer* peer = new SMTPPeer;
    if (!peer->available()) return 0;

    // First carry the recorded HTTP seed's Base64 challenge unchanged into
    // the distinct SMTP AUTH NTLM call path.
    std::string original = originalHTTPChallenge(data, size);
    if (!original.empty()) exerciseSMTP(*peer, original);

    // Also expose raw, independently mutable descriptor fields inside a
    // correctly framed SMTP Type 2 challenge.
    exerciseSMTP(*peer, constructedChallenge(data, size));
    return 0;
}